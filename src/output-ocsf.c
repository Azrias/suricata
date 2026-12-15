/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

#include "suricata-common.h"
#include "conf.h"
#include "decode.h"
#include "flow.h"
#include "app-layer-ssh.h"
#include "output.h"
#include "output-json.h"
#include "output-json-ocsf.h"
#include "output-ocsf.h"
#include "output-ocsf-dns.h"
#include "output-ocsf-sessions.h"
#include "output-ocsf-transfer.h"
#include "suricata.h"
#include "util-buffer.h"
#include "util-debug.h"
#include "util-logopenfile.h"

typedef struct OcsfLogConfig_ {
    LogFileCtx *file_ctx;
    bool http_server_only;
    int pcap_server_family;
    uint8_t pcap_server_ip[16];
} OcsfLogConfig;

typedef struct OcsfLogThread_ {
    const OcsfLogConfig *config;
    MemBuffer *buffer;
    bool buffer_warning;
} OcsfLogThread;

SCJsonBuilder *OCSFBuildEvent(const Packet *p, uint32_t class_uid, uint32_t activity_id)
{
    SCJsonBuilder *event = SCJbNewObject();
    if (event == NULL)
        return NULL;

    SCJbSetUint(event, "activity_id", activity_id);
    SCJbSetUint(event, "category_uid", 4);
    SCJbSetUint(event, "class_uid", class_uid);
    SCJbSetUint(event, "type_uid", class_uid * 100 + activity_id);
    SCJbSetUint(event, "severity_id", 1);
    SCJbSetUint(event, "time", SCTIME_MSECS(p->ts));
    SCJbOpenObject(event, "metadata");
    SCJbSetString(event, "version", "1.10.0");
    SCJbOpenObject(event, "product");
    SCJbSetString(event, "name", "Suricata");
    SCJbSetString(event, "vendor_name", "Open Information Security Foundation");
    SCJbSetString(event, "version", PROG_VER);
    SCJbClose(event);
    SCJbClose(event);
    return event;
}

static void OcsfAddEndpoint(
        SCJsonBuilder *event, const char *key, const char *ip, Port port, bool log_port)
{
    if (*ip == '\0')
        return;
    SCJbOpenObject(event, key);
    SCJbSetString(event, "ip", ip);
    if (log_port)
        SCJbSetUint(event, "port", port);
    SCJbClose(event);
}

void OCSFAddEndpoints(SCJsonBuilder *event, const Packet *p,
        enum SCOutputJsonLogDirection direction)
{
    JsonAddrInfo addr = json_addr_info_zero;
    OutputJsonCommonSettings settings = { .compress_ipv6 = true };
    JsonAddrInfoInit(p, direction, &addr, &settings);
    OcsfAddEndpoint(event, "src_endpoint", addr.src_ip, addr.sp, addr.log_port);
    OcsfAddEndpoint(event, "dst_endpoint", addr.dst_ip, addr.dp, addr.log_port);
}

void OCSFAddNetworkInfo(SCJsonBuilder *event, const Packet *p, const char *app_protocol)
{
    SCJbSetString(event, "app_protocol_name", app_protocol);
    SCJbOpenObject(event, "connection_info");
    /* The capture does not establish trust-boundary direction. */
    SCJbSetUint(event, "direction_id", 0);
    const uint8_t protocol = PacketGetIPProto(p);
    if (protocol == IPPROTO_TCP)
        SCJbSetString(event, "protocol_name", "tcp");
    else if (protocol == IPPROTO_UDP)
        SCJbSetString(event, "protocol_name", "udp");
    SCJbSetUint(event, "protocol_num", protocol);
    if (PacketIsIPv4(p))
        SCJbSetUint(event, "protocol_ver_id", 4);
    else if (PacketIsIPv6(p))
        SCJbSetUint(event, "protocol_ver_id", 6);
    if (p->flow != NULL) {
        char flow_id[sizeof("18446744073709551615")];
        snprintf(flow_id, sizeof(flow_id), "%" PRIu64, FlowGetId(p->flow));
        SCJbSetString(event, "uid", flow_id);
    }
    SCJbClose(event);
}

SCJsonBuilder *OCSFBuildNetworkEvent(const Packet *p, enum SCOutputJsonLogDirection direction,
        const char *app_protocol, uint32_t class_uid, uint32_t activity_id)
{
    SCJsonBuilder *event = OCSFBuildEvent(p, class_uid, activity_id);
    if (event != NULL) {
        OCSFAddEndpoints(event, p, direction);
        OCSFAddNetworkInfo(event, p, app_protocol);
    }
    return event;
}

json_t *OCSFBuilderToJson(SCJsonBuilder *builder)
{
    if (builder == NULL)
        return NULL;
    json_t *root = NULL;
    if (SCJbClose(builder))
        root = json_loadb((const char *)SCJbPtr(builder), SCJbLen(builder), JSON_ALLOW_NUL, NULL);
    SCJbFree(builder);
    return root;
}

static void OcsfWriteEvent(OcsfLogThread *thread, SCJsonBuilder *event)
{
    if (event == NULL)
        return;

    const size_t len = SCJbLen(event);
    const uint32_t capacity = MEMBUFFER_SIZE(thread->buffer);
    /* LogFileWrite adds a newline, and MemBuffer reserves a byte for NUL. */
    if (len > UINT32_MAX - 2 ||
            (len + 2 > capacity &&
                    MemBufferExpand(&thread->buffer, (uint32_t)(len + 2 - capacity)) < 0)) {
        if (!thread->buffer_warning) {
            SCLogWarning("Could not buffer an OCSF event. The event will be dropped.");
            thread->buffer_warning = true;
        }
    } else {
        MemBufferReset(thread->buffer);
        MemBufferWriteRaw(thread->buffer, SCJbPtr(event), (uint32_t)len);
        LogFileWrite(thread->config->file_ctx, thread->buffer);
    }

    SCJbFree(event);
}

static bool OcsfHttpRequestIsFromRemoteClient(const OcsfLogConfig *config, const Flow *flow)
{
    const uint8_t direction = FlowGetCaptureDirection(flow, TOSERVER);
    if (direction != CAPTURE_DIRECTION_UNKNOWN)
        return direction == CAPTURE_DIRECTION_LOCAL_IN;

    const SCRunMode runmode = SCRunmodeGet();
    if (runmode != RUNMODE_PCAP_FILE && runmode != RUNMODE_UNIX_SOCKET)
        return false;

    const bool reversed = (flow->flags & FLOW_DIR_REVERSED) != 0;
    const uint8_t *server = reversed ? flow->src.addr_data8 : flow->dst.addr_data8;
    const uint8_t *client = reversed ? flow->dst.addr_data8 : flow->src.addr_data8;
    if (config->pcap_server_family == AF_INET && FLOW_IS_IPV4(flow)) {
        return client[0] != 127 && server[0] != 127 && memcmp(client, server, 4) != 0 &&
               memcmp(server, config->pcap_server_ip, 4) == 0;
    }
    if (config->pcap_server_family == AF_INET6 && FLOW_IS_IPV6(flow)) {
        static const uint8_t loopback[16] = { [15] = 1 };
        return memcmp(client, loopback, sizeof(loopback)) != 0 &&
               memcmp(server, loopback, sizeof(loopback)) != 0 &&
               memcmp(client, server, sizeof(loopback)) != 0 &&
               memcmp(server, config->pcap_server_ip, sizeof(loopback)) == 0;
    }
    return false;
}

static int OcsfTxLogger(ThreadVars *tv, void *thread_data, const Packet *p, Flow *f, void *state,
        void *tx, uint64_t tx_id)
{
    OcsfLogThread *thread = thread_data;
    const bool server_only = thread->config->http_server_only;
    if (server_only &&
            ((f->alproto != ALPROTO_HTTP1 && f->alproto != ALPROTO_HTTP2 &&
                     f->alproto != ALPROTO_DOH2) ||
                    !OcsfHttpRequestIsFromRemoteClient(thread->config, f))) {
        return TM_ECODE_OK;
    }

    SCJsonBuilder *event = NULL;
    switch (f->alproto) {
        case ALPROTO_HTTP1:
            event = OCSFHttpBuildEvent(p, tx, tx_id, server_only);
            break;
        case ALPROTO_DOH2:
            if (!server_only) {
                OcsfWriteEvent(thread, OCSFDoh2QueryBuildEvent(p, state, tx, tx_id));
                OcsfWriteEvent(thread, OCSFDoh2ResponseBuildEvent(p, state, tx, tx_id));
            }
            /* The stream is also an observed HTTP/2 transaction. */
            /* fall through */
        case ALPROTO_HTTP2:
            event = OCSFHttp2BuildEvent(p, state, tx, tx_id, server_only);
            break;
        case ALPROTO_DNS:
            event = OCSFDnsBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_MDNS:
            event = OCSFMdnsBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_LLMNR:
            event = OCSFLLmnrBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_DHCP:
            event = OCSFDhcpBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_NTP:
            event = OCSFNtpBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_SMTP:
            event = OCSFSmtpBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_FTP:
            event = OCSFFtpBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_FTPDATA:
            event = OCSFFtpDataBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_SMB:
            event = OCSFSmbBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_SSH:
            event = OCSFSshBuildEvent(p, state, tx, tx_id);
            break;
        case ALPROTO_RDP:
            event = OCSFRdpBuildEvent(p, state, tx, tx_id);
            break;
    }
    OcsfWriteEvent(thread, event);
    return TM_ECODE_OK;
}

static TmEcode OcsfLogThreadInit(ThreadVars *tv, const void *initdata, void **data)
{
    const OutputCtx *output_ctx = initdata;
    if (output_ctx == NULL)
        return TM_ECODE_FAILED;

    OcsfLogThread *thread = SCCalloc(1, sizeof(*thread));
    if (thread == NULL)
        return TM_ECODE_FAILED;

    thread->buffer = MemBufferCreateNew(4096);
    if (thread->buffer == NULL) {
        SCFree(thread);
        return TM_ECODE_FAILED;
    }

    thread->config = output_ctx->data;
    *data = thread;
    return TM_ECODE_OK;
}

static TmEcode OcsfLogThreadDeinit(ThreadVars *tv, void *data)
{
    OcsfLogThread *thread = data;
    if (thread != NULL) {
        MemBufferFree(thread->buffer);
        SCFree(thread);
    }
    return TM_ECODE_OK;
}

static void OcsfLogDeinit(OutputCtx *output_ctx)
{
    OcsfLogConfig *config = output_ctx->data;
    LogFileFreeCtx(config->file_ctx);
    SCFree(config);
    SCFree(output_ctx);
}

static OutputInitResult OcsfLogInit(SCConfNode *conf)
{
    OutputInitResult result = { NULL, false };
    const char *filetype = SCConfNodeLookupChildValue(conf, "filetype");
    if (filetype != NULL && strcasecmp(filetype, DEFAULT_LOG_FILETYPE) != 0 &&
            strcasecmp(filetype, "file") != 0) {
        SCLogError("ocsf-log supports only regular files");
        return result;
    }

    OutputCtx *output_ctx = SCCalloc(1, sizeof(*output_ctx));
    if (output_ctx == NULL)
        return result;

    OcsfLogConfig *config = SCCalloc(1, sizeof(*config));
    if (config == NULL) {
        SCFree(output_ctx);
        return result;
    }
    output_ctx->data = config;
    config->http_server_only = SCConfNodeChildValueIsTrue(conf, "http-server-only");
    const char *pcap_server_ip = SCConfNodeLookupChildValue(conf, "http-pcap-server-ip");
    if (config->http_server_only && pcap_server_ip != NULL) {
        if (inet_pton(AF_INET, pcap_server_ip, config->pcap_server_ip) == 1) {
            config->pcap_server_family = AF_INET;
        } else if (inet_pton(AF_INET6, pcap_server_ip, config->pcap_server_ip) == 1) {
            config->pcap_server_family = AF_INET6;
        } else {
            SCLogError("ocsf-log.http-pcap-server-ip must be an IPv4 or IPv6 address");
            OcsfLogDeinit(output_ctx);
            return result;
        }
    }

    config->file_ctx = LogFileNewCtx();
    if (config->file_ctx == NULL) {
        OcsfLogDeinit(output_ctx);
        return result;
    }
    config->file_ctx->type = LOGFILE_TYPE_FILE;
    if (SCConfLogOpenGeneric(conf, config->file_ctx, "ocsf.json", 1) < 0) {
        OcsfLogDeinit(output_ctx);
        return result;
    }

    output_ctx->DeInit = OcsfLogDeinit;
    result.ctx = output_ctx;
    result.ok = true;
    return result;
}

void OutputOcsfRegister(void)
{
    static const struct {
        AppProto proto;
        const char *name;
    } loggers[] = {
        { ALPROTO_HTTP1, "ocsf-log.http" }, { ALPROTO_DNS, "ocsf-log.dns" },
        { ALPROTO_MDNS, "ocsf-log.mdns" }, { ALPROTO_LLMNR, "ocsf-log.llmnr" },
        { ALPROTO_DHCP, "ocsf-log.dhcp" }, { ALPROTO_NTP, "ocsf-log.ntp" },
        { ALPROTO_SMTP, "ocsf-log.smtp" }, { ALPROTO_FTP, "ocsf-log.ftp" },
        { ALPROTO_FTPDATA, "ocsf-log.ftp-data" }, { ALPROTO_SMB, "ocsf-log.smb" },
        { ALPROTO_RDP, "ocsf-log.rdp" },
    };

    OutputRegisterModule("OcsfLog", "ocsf-log", OcsfLogInit);
    for (size_t i = 0; i < ARRAY_SIZE(loggers); i++) {
        OutputRegisterTxSubModule(LOGGER_OCSF_TX, "ocsf-log", loggers[i].name, loggers[i].name,
                NULL, loggers[i].proto, OcsfTxLogger, OcsfLogThreadInit, OcsfLogThreadDeinit);
    }
    OutputRegisterTxSubModuleWithCondition(LOGGER_OCSF_TX, "ocsf-log", "ocsf-log.ssh",
            "ocsf-log.ssh", NULL, ALPROTO_SSH, OcsfTxLogger, SSHTxLogCondition, OcsfLogThreadInit,
            OcsfLogThreadDeinit);
    OutputRegisterTxSubModuleWithProgressSubState(LOGGER_OCSF_TX, "ocsf-log", "ocsf-log.http2",
            "ocsf-log.http2", NULL, ALPROTO_HTTP2, HTTP2TxTypeStream, OcsfTxLogger, HTTP2ProgClosed,
            HTTP2ProgClosed, OcsfLogThreadInit, OcsfLogThreadDeinit);
    OutputRegisterTxSubModuleWithProgressSubState(LOGGER_OCSF_TX, "ocsf-log", "ocsf-log.doh2",
            "ocsf-log.doh2", NULL, ALPROTO_DOH2, HTTP2TxTypeStream, OcsfTxLogger, HTTP2ProgClosed,
            HTTP2ProgClosed, OcsfLogThreadInit, OcsfLogThreadDeinit);
}
