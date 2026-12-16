/* Copyright (C) 2007-2023 Open Information Security Foundation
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

/**
 * \file
 *
 * \author Tom DeCanio <td@npulsetech.com>
 *
 * Logs detection and monitoring events in JSON format.
 *
 */

#include "suricata-common.h"
#include "flow.h"
#include "conf.h"

#include "util-debug.h"
#include "util-var-name.h"
#include "util-macset.h"

#include "util-unittest-helper.h"

#include "detect-engine.h"
#include "util-classification-config.h"
#include "util-syslog.h"

/* Internal output plugins */
#include "output-eve-syslog.h"
#include "output-eve-null.h"

#include "output.h"
#include "output-json.h"

#include "util-byte.h"
#include "util-print.h"
#include "util-proto-name.h"
#include "util-buffer.h"
#include "util-logopenfile.h"
#include "util-log-redis.h"
#include "util-device-private.h"
#include "util-validate.h"

#include "flow-var.h"
#include "flow-bit.h"
#include "flow-storage.h"

#include "source-pcap-file-helper.h"

#define DEFAULT_LOG_FILENAME "eve.json"
#define MODULE_NAME "OutputJSON"

#define MAX_JSON_SIZE 2048

static void OutputJsonDeInitCtx(OutputCtx *);
static SCRWLock eve_reload_lock = PTHREAD_RWLOCK_INITIALIZER;
static TAILQ_HEAD(, OutputJsonCtx_) eve_reload_instances =
        TAILQ_HEAD_INITIALIZER(eve_reload_instances);
static void CreateEveCommunityFlowId(SCJsonBuilder *js, const Flow *f, const uint16_t seed);
static int CreateJSONEther(
        SCJsonBuilder *parent, const Packet *p, const Flow *f, enum SCOutputJsonLogDirection dir);

static const char *TRAFFIC_ID_PREFIX = "traffic/id/";
static const char *TRAFFIC_LABEL_PREFIX = "traffic/label/";
static size_t traffic_id_prefix_len = 0;
static size_t traffic_label_prefix_len = 0;

const JsonAddrInfo json_addr_info_zero;

void OutputJsonRegister (void)
{
    OutputRegisterModule(MODULE_NAME, "eve-log", OutputJsonInitCtx);

    traffic_id_prefix_len = strlen(TRAFFIC_ID_PREFIX);
    traffic_label_prefix_len = strlen(TRAFFIC_LABEL_PREFIX);

    // Register output file types that use the new eve filetype registration
    // API.
    SyslogInitialize();
    NullLogInitialize();
}

json_t *SCJsonString(const char *val)
{
    if (val == NULL){
        return NULL;
    }
    json_t * retval = json_string(val);
    char retbuf[MAX_JSON_SIZE] = {0};
    if (retval == NULL) {
        uint32_t u = 0;
        uint32_t offset = 0;
        for (u = 0; u < strlen(val); u++) {
            if (isprint(val[u])) {
                PrintBufferData(retbuf, &offset, MAX_JSON_SIZE-1, "%c",
                        val[u]);
            } else {
                PrintBufferData(retbuf, &offset, MAX_JSON_SIZE-1,
                        "\\x%02X", val[u]);
            }
        }
        retbuf[offset] = '\0';
        retval = json_string(retbuf);
    }
    return retval;
}

/* Default Sensor ID value */

void EveFileInfo(SCJsonBuilder *jb, const File *ff, const uint64_t tx_id, const uint16_t flags)
{
    SCJbSetStringFromBytes(jb, "filename", ff->name, ff->name_len);

    if (ff->sid_cnt > 0) {
        SCJbOpenArray(jb, "sid");
        for (uint32_t i = 0; ff->sid != NULL && i < ff->sid_cnt; i++) {
            SCJbAppendUint(jb, ff->sid[i]);
        }
        SCJbClose(jb);
    }

#ifdef HAVE_MAGIC
    if (ff->magic)
        SCJbSetString(jb, "magic", (char *)ff->magic);
#endif
    SCJbSetBool(jb, "gaps", ff->flags & FILE_HAS_GAPS);
    switch (ff->state) {
        case FILE_STATE_CLOSED:
            JB_SET_STRING(jb, "state", "CLOSED");
            if (ff->flags & FILE_MD5) {
                SCJbSetHex(jb, "md5", (uint8_t *)ff->md5, (uint32_t)sizeof(ff->md5));
            }
            if (ff->flags & FILE_SHA1) {
                SCJbSetHex(jb, "sha1", (uint8_t *)ff->sha1, (uint32_t)sizeof(ff->sha1));
            }
            break;
        case FILE_STATE_TRUNCATED:
            JB_SET_STRING(jb, "state", "TRUNCATED");
            break;
        case FILE_STATE_ERROR:
            JB_SET_STRING(jb, "state", "ERROR");
            break;
        default:
            JB_SET_STRING(jb, "state", "UNKNOWN");
            break;
    }

    if (ff->flags & FILE_SHA256) {
        SCJbSetHex(jb, "sha256", (uint8_t *)ff->sha256, (uint32_t)sizeof(ff->sha256));
    }

    if (flags & FILE_STORED) {
        JB_SET_TRUE(jb, "stored");
        SCJbSetUint(jb, "file_id", ff->file_store_id);
    } else {
        JB_SET_FALSE(jb, "stored");
        if (flags & FILE_STORE) {
            JB_SET_TRUE(jb, "storing");
        }
    }

    SCJbSetUint(jb, "size", FileTrackedSize(ff));
    if (ff->end > 0) {
        SCJbSetUint(jb, "start", ff->start);
        SCJbSetUint(jb, "end", ff->end);
    }
    SCJbSetUint(jb, "tx_id", tx_id);
}

static void EveAddPacketVars(const Packet *p, SCJsonBuilder *js_vars)
{
    if (p == NULL || p->pktvar == NULL) {
        return;
    }
    PktVar *pv = p->pktvar;
    bool open = false;
    while (pv != NULL) {
        if (pv->key || pv->id > 0) {
            if (!open) {
                SCJbOpenArray(js_vars, "pktvars");
                open = true;
            }
            SCJbStartObject(js_vars);

            if (pv->key != NULL) {
                uint32_t offset = 0;
                DEBUG_VALIDATE_BUG_ON(pv->key_len > UINT16_MAX);
                uint8_t keybuf[pv->key_len + 1];
                PrintStringsToBuffer(keybuf, &offset, pv->key_len + 1, pv->key, pv->key_len);
                SCJbSetPrintAsciiString(js_vars, (char *)keybuf, pv->value, pv->value_len);
            } else {
                const char *varname = VarNameStoreLookupById(pv->id, VAR_TYPE_PKT_VAR);
                SCJbSetPrintAsciiString(js_vars, varname, pv->value, pv->value_len);
            }
            SCJbClose(js_vars);
        }
        pv = pv->next;
    }
    if (open) {
        SCJbClose(js_vars);
    }
}

/**
 * \brief Check if string s has prefix prefix.
 *
 * \retval true if string has prefix
 * \retval false if string does not have prefix
 *
 * TODO: Move to file with other string handling functions.
 */
static bool SCStringHasPrefix(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static void EveAddFlowVars(const Flow *f, SCJsonBuilder *js_root, SCJsonBuilder **js_traffic)
{
    if (f == NULL || f->flowvar == NULL) {
        return;
    }
    SCJsonBuilder *js_flowvars = NULL;
    SCJsonBuilder *js_traffic_id = NULL;
    SCJsonBuilder *js_traffic_label = NULL;
    SCJsonBuilder *js_flowints = NULL;
    SCJsonBuilder *js_entropyvals = NULL;
    SCJsonBuilder *js_flowbits = NULL;
    GenericVar *gv = f->flowvar;
    while (gv != NULL) {
        if (gv->type == DETECT_FLOWVAR || gv->type == DETECT_FLOWINT) {
            FlowVar *fv = (FlowVar *)gv;
            if (fv->datatype == FLOWVAR_TYPE_STR && fv->key == NULL) {
                const char *varname = VarNameStoreLookupById(fv->idx,
                        VAR_TYPE_FLOW_VAR);
                if (varname) {
                    if (js_flowvars == NULL) {
                        js_flowvars = SCJbNewArray();
                        if (js_flowvars == NULL)
                            break;
                    }

                    SCJbStartObject(js_flowvars);
                    SCJbSetPrintAsciiString(
                            js_flowvars, varname, fv->data.fv_str.value, fv->data.fv_str.value_len);
                    SCJbClose(js_flowvars);
                }
            } else if (fv->datatype == FLOWVAR_TYPE_STR && fv->key != NULL) {
                if (js_flowvars == NULL) {
                    js_flowvars = SCJbNewArray();
                    if (js_flowvars == NULL)
                        break;
                }

                // fv->keylen is uint16
                uint8_t keybuf[fv->keylen + 1];
                uint32_t offset = 0;
                PrintStringsToBuffer(keybuf, &offset, fv->keylen + 1, fv->key, fv->keylen);

                SCJbStartObject(js_flowvars);
                SCJbSetPrintAsciiString(js_flowvars, (const char *)keybuf, fv->data.fv_str.value,
                        fv->data.fv_str.value_len);
                SCJbClose(js_flowvars);
            } else if (fv->datatype == FLOWVAR_TYPE_FLOAT) {
                const char *varname = VarNameStoreLookupById(fv->idx, VAR_TYPE_FLOW_FLOAT);
                if (varname) {
                    if (js_entropyvals == NULL) {
                        js_entropyvals = SCJbNewObject();
                        if (js_entropyvals == NULL)
                            break;
                    }
                    SCJbSetFloat(js_entropyvals, varname, fv->data.fv_float.value);
                }

            } else if (fv->datatype == FLOWVAR_TYPE_INT) {
                const char *varname = VarNameStoreLookupById(fv->idx,
                        VAR_TYPE_FLOW_INT);
                if (varname) {
                    if (js_flowints == NULL) {
                        js_flowints = SCJbNewObject();
                        if (js_flowints == NULL)
                            break;
                    }
                    SCJbSetUint(js_flowints, varname, fv->data.fv_int.value);
                }
            }
        } else if (gv->type == DETECT_FLOWBITS) {
            FlowBit *fb = (FlowBit *)gv;
            const char *varname = VarNameStoreLookupById(fb->idx,
                    VAR_TYPE_FLOW_BIT);
            if (varname) {
                if (SCStringHasPrefix(varname, TRAFFIC_ID_PREFIX)) {
                    if (js_traffic_id == NULL) {
                        js_traffic_id = SCJbNewArray();
                        if (unlikely(js_traffic_id == NULL)) {
                            break;
                        }
                    }
                    SCJbAppendString(js_traffic_id, &varname[traffic_id_prefix_len]);
                } else if (SCStringHasPrefix(varname, TRAFFIC_LABEL_PREFIX)) {
                    if (js_traffic_label == NULL) {
                        js_traffic_label = SCJbNewArray();
                        if (unlikely(js_traffic_label == NULL)) {
                            break;
                        }
                    }
                    SCJbAppendString(js_traffic_label, &varname[traffic_label_prefix_len]);
                } else {
                    if (js_flowbits == NULL) {
                        js_flowbits = SCJbNewArray();
                        if (unlikely(js_flowbits == NULL))
                            break;
                    }
                    SCJbAppendString(js_flowbits, varname);
                }
            }
        }
        gv = gv->next;
    }
    if (js_flowbits) {
        SCJbClose(js_flowbits);
        SCJbSetObject(js_root, "flowbits", js_flowbits);
        SCJbFree(js_flowbits);
    }
    if (js_flowints) {
        SCJbClose(js_flowints);
        SCJbSetObject(js_root, "flowints", js_flowints);
        SCJbFree(js_flowints);
    }
    if (js_entropyvals) {
        SCJbClose(js_entropyvals);
        SCJbSetObject(js_root, "entropy", js_entropyvals);
        SCJbFree(js_entropyvals);
    }
    if (js_flowvars) {
        SCJbClose(js_flowvars);
        SCJbSetObject(js_root, "flowvars", js_flowvars);
        SCJbFree(js_flowvars);
    }

    if (js_traffic_id != NULL || js_traffic_label != NULL) {
        *js_traffic = SCJbNewObject();
        if (likely(*js_traffic != NULL)) {
            if (js_traffic_id != NULL) {
                SCJbClose(js_traffic_id);
                SCJbSetObject(*js_traffic, "id", js_traffic_id);
                SCJbFree(js_traffic_id);
            }
            if (js_traffic_label != NULL) {
                SCJbClose(js_traffic_label);
                SCJbSetObject(*js_traffic, "label", js_traffic_label);
                SCJbFree(js_traffic_label);
            }
            SCJbClose(*js_traffic);
        }
    }
}

void EveAddMetadata(const Packet *p, const Flow *f, SCJsonBuilder *js)
{
    if ((p && p->pktvar) || (f && f->flowvar)) {
        SCJsonBuilder *js_vars = SCJbNewObject();
        if (js_vars) {
            if (f && f->flowvar) {
                SCJsonBuilder *js_traffic = NULL;
                EveAddFlowVars(f, js_vars, &js_traffic);
                if (js_traffic != NULL) {
                    SCJbSetObject(js, "traffic", js_traffic);
                    SCJbFree(js_traffic);
                }
            }
            if (p && p->pktvar) {
                EveAddPacketVars(p, js_vars);
            }
            SCJbClose(js_vars);
            SCJbSetObject(js, "metadata", js_vars);
            SCJbFree(js_vars);
        }
    }
}

void EveAddCommonOptions(const OutputJsonCommonSettings *cfg, const Packet *p, const Flow *f,
        SCJsonBuilder *js, enum SCOutputJsonLogDirection dir)
{
    if (cfg->include_suricata_version) {
        SCJbSetString(js, "suricata_version", PROG_VER);
    }
    if (cfg->include_metadata) {
        EveAddMetadata(p, f, js);
    }
    if (cfg->include_ethernet) {
        CreateJSONEther(js, p, f, dir);
    }
    if (cfg->include_community_id && f != NULL) {
        CreateEveCommunityFlowId(js, f, cfg->community_id_seed);
    }
    if (f != NULL && f->tenant_id > 0) {
        SCJbSetUint(js, "tenant_id", f->tenant_id);
    }
}

/**
 * \brief Jsonify a packet
 *
 * \param p Packet
 * \param js JSON object
 * \param max_length If non-zero, restricts the number of packet data bytes handled.
 */
void EvePacket(const Packet *p, SCJsonBuilder *js, uint32_t max_length)
{
    uint32_t max_len = max_length == 0 ? GET_PKT_LEN(p) : max_length;
    SCJbSetBase64(js, "packet", GET_PKT_DATA(p), max_len);

    if (!SCJbOpenObject(js, "packet_info")) {
        return;
    }
    if (!SCJbSetUint(js, "linktype", p->datalink)) {
        SCJbClose(js);
        return;
    }

    const char *dl_name = DatalinkValueToName(p->datalink);

    // Intentionally ignore the return value from SCJbSetString and proceed
    // so the jb object is closed
    (void)SCJbSetString(js, "linktype_name", dl_name == NULL ? "n/a" : dl_name);

    SCJbClose(js);
}

/** \brief jsonify tcp flags field
 *  Only add 'true' fields in an attempt to keep things reasonably compact.
 */
void EveTcpFlags(const uint8_t flags, SCJsonBuilder *js)
{
    if (flags & TH_SYN)
        JB_SET_TRUE(js, "syn");
    if (flags & TH_FIN)
        JB_SET_TRUE(js, "fin");
    if (flags & TH_RST)
        JB_SET_TRUE(js, "rst");
    if (flags & TH_PUSH)
        JB_SET_TRUE(js, "psh");
    if (flags & TH_ACK)
        JB_SET_TRUE(js, "ack");
    if (flags & TH_URG)
        JB_SET_TRUE(js, "urg");
    if (flags & TH_ECN)
        JB_SET_TRUE(js, "ecn");
    if (flags & TH_CWR)
        JB_SET_TRUE(js, "cwr");
}

void JsonAddrInfoInit(const Packet *p, enum SCOutputJsonLogDirection dir, JsonAddrInfo *addr,
        OutputJsonCommonSettings *cfg)
{
    Port sp, dp;

    const void *src_ip = NULL;
    const void *dst_ip = NULL;

    switch (dir) {
        case LOG_DIR_PACKET:
            if (PacketIsIPv4(p)) {
                src_ip = GET_IPV4_SRC_ADDR_PTR(p);
                dst_ip = GET_IPV4_DST_ADDR_PTR(p);
            } else if (PacketIsIPv6(p)) {
                src_ip = GET_IPV6_SRC_ADDR(p);
                dst_ip = GET_IPV6_DST_ADDR(p);
            } else {
                /* Not an IP packet so don't do anything */
                return;
            }
            sp = p->sp;
            dp = p->dp;
            break;
        case LOG_DIR_FLOW:
        case LOG_DIR_FLOW_TOSERVER:
            if ((PKT_IS_TOSERVER(p))) {
                if (PacketIsIPv4(p)) {
                    src_ip = GET_IPV4_SRC_ADDR_PTR(p);
                    dst_ip = GET_IPV4_DST_ADDR_PTR(p);
                } else if (PacketIsIPv6(p)) {
                    src_ip = GET_IPV6_SRC_ADDR(p);
                    dst_ip = GET_IPV6_DST_ADDR(p);
                }
                sp = p->sp;
                dp = p->dp;
            } else {
                if (PacketIsIPv4(p)) {
                    src_ip = GET_IPV4_DST_ADDR_PTR(p);
                    dst_ip = GET_IPV4_SRC_ADDR_PTR(p);
                } else if (PacketIsIPv6(p)) {
                    src_ip = GET_IPV6_DST_ADDR(p);
                    dst_ip = GET_IPV6_SRC_ADDR(p);
                }
                sp = p->dp;
                dp = p->sp;
            }
            break;
        case LOG_DIR_FLOW_TOCLIENT:
            if ((PKT_IS_TOCLIENT(p))) {
                if (PacketIsIPv4(p)) {
                    src_ip = GET_IPV4_SRC_ADDR_PTR(p);
                    dst_ip = GET_IPV4_DST_ADDR_PTR(p);
                } else if (PacketIsIPv6(p)) {
                    src_ip = GET_IPV6_SRC_ADDR(p);
                    dst_ip = GET_IPV6_DST_ADDR(p);
                }
                sp = p->sp;
                dp = p->dp;
            } else {
                if (PacketIsIPv4(p)) {
                    src_ip = GET_IPV4_DST_ADDR_PTR(p);
                    dst_ip = GET_IPV4_SRC_ADDR_PTR(p);
                } else if (PacketIsIPv6(p)) {
                    src_ip = GET_IPV6_DST_ADDR(p);
                    dst_ip = GET_IPV6_SRC_ADDR(p);
                }
                sp = p->dp;
                dp = p->sp;
            }
            break;
        default:
            DEBUG_VALIDATE_BUG_ON(1);
            return;
    }

    if (PacketIsIPv4(p)) {
        PrintInet(AF_INET, (const void *)src_ip, addr->src_ip, JSON_ADDR_LEN);
        PrintInet(AF_INET, (const void *)dst_ip, addr->dst_ip, JSON_ADDR_LEN);
    } else if (PacketIsIPv6(p)) {
        PrintInetIPv6((const void *)src_ip, addr->src_ip, sizeof(addr->src_ip), cfg->compress_ipv6);
        PrintInetIPv6((const void *)dst_ip, addr->dst_ip, sizeof(addr->dst_ip), cfg->compress_ipv6);
    }

    switch (p->proto) {
        case IPPROTO_UDP:
        case IPPROTO_TCP:
        case IPPROTO_SCTP:
            addr->sp = sp;
            addr->dp = dp;
            addr->log_port = true;
            break;
        default:
            addr->log_port = false;
            break;
    }

    if (SCProtoNameValid(PacketGetIPProto(p))) {
        strlcpy(addr->proto, known_proto[PacketGetIPProto(p)], sizeof(addr->proto));
    } else {
        snprintf(addr->proto, sizeof(addr->proto), "%" PRIu32, PacketGetIPProto(p));
    }
}

#define COMMUNITY_ID_BUF_SIZE 64

static bool CalculateCommunityFlowIdv4(const Flow *f,
        const uint16_t seed, unsigned char *base64buf)
{
    struct {
        uint16_t seed;
        uint32_t src;
        uint32_t dst;
        uint8_t proto;
        uint8_t pad0;
        uint16_t sp;
        uint16_t dp;
    } __attribute__((__packed__)) ipv4;

    uint32_t src = f->src.addr_data32[0];
    uint32_t dst = f->dst.addr_data32[0];
    uint16_t sp = f->sp;
    if (f->proto == IPPROTO_ICMP)
        sp = f->icmp_s.type;
    sp = htons(sp);
    uint16_t dp = f->dp;
    if (f->proto == IPPROTO_ICMP)
        dp = f->icmp_d.type;
    dp = htons(dp);

    ipv4.seed = htons(seed);
    if (ntohl(src) < ntohl(dst) || (src == dst && ntohs(sp) < ntohs(dp))) {
        ipv4.src = src;
        ipv4.dst = dst;
        ipv4.sp = sp;
        ipv4.dp = dp;
    } else {
        ipv4.src = dst;
        ipv4.dst = src;
        ipv4.sp = dp;
        ipv4.dp = sp;
    }
    ipv4.proto = f->proto;
    ipv4.pad0 = 0;

    uint8_t hash[20];
    if (SCSha1HashBuffer((const uint8_t *)&ipv4, sizeof(ipv4), hash, sizeof(hash)) == 1) {
        strlcpy((char *)base64buf, "1:", COMMUNITY_ID_BUF_SIZE);
        unsigned long out_len = COMMUNITY_ID_BUF_SIZE - 2;
        if (SCBase64Encode(hash, sizeof(hash), base64buf + 2, &out_len) == SC_BASE64_OK) {
            return true;
        }
    }
    return false;
}

static bool CalculateCommunityFlowIdv6(const Flow *f,
        const uint16_t seed, unsigned char *base64buf)
{
    struct {
        uint16_t seed;
        uint32_t src[4];
        uint32_t dst[4];
        uint8_t proto;
        uint8_t pad0;
        uint16_t sp;
        uint16_t dp;
    } __attribute__((__packed__)) ipv6;

    uint16_t sp = f->sp;
    if (f->proto == IPPROTO_ICMPV6)
        sp = f->icmp_s.type;
    sp = htons(sp);
    uint16_t dp = f->dp;
    if (f->proto == IPPROTO_ICMPV6)
        dp = f->icmp_d.type;
    dp = htons(dp);

    ipv6.seed = htons(seed);
    int cmp_r = memcmp(&f->src, &f->dst, sizeof(f->src));
    if ((cmp_r < 0) || (cmp_r == 0 && ntohs(sp) < ntohs(dp))) {
        memcpy(&ipv6.src, &f->src.addr_data32, 16);
        memcpy(&ipv6.dst, &f->dst.addr_data32, 16);
        ipv6.sp = sp;
        ipv6.dp = dp;
    } else {
        memcpy(&ipv6.src, &f->dst.addr_data32, 16);
        memcpy(&ipv6.dst, &f->src.addr_data32, 16);
        ipv6.sp = dp;
        ipv6.dp = sp;
    }
    ipv6.proto = f->proto;
    ipv6.pad0 = 0;

    uint8_t hash[20];
    if (SCSha1HashBuffer((const uint8_t *)&ipv6, sizeof(ipv6), hash, sizeof(hash)) == 1) {
        strlcpy((char *)base64buf, "1:", COMMUNITY_ID_BUF_SIZE);
        unsigned long out_len = COMMUNITY_ID_BUF_SIZE - 2;
        if (SCBase64Encode(hash, sizeof(hash), base64buf + 2, &out_len) == SC_BASE64_OK) {
            return true;
        }
    }
    return false;
}

static void CreateEveCommunityFlowId(SCJsonBuilder *js, const Flow *f, const uint16_t seed)
{
    unsigned char buf[COMMUNITY_ID_BUF_SIZE];
    if (f->flags & FLOW_IPV4) {
        if (CalculateCommunityFlowIdv4(f, seed, buf)) {
            SCJbSetString(js, "community_id", (const char *)buf);
        }
    } else if (f->flags & FLOW_IPV6) {
        if (CalculateCommunityFlowIdv6(f, seed, buf)) {
            SCJbSetString(js, "community_id", (const char *)buf);
        }
    }
}

void CreateEveFlowId(SCJsonBuilder *js, const Flow *f)
{
    if (f == NULL) {
        return;
    }
    uint64_t flow_id = FlowGetId(f);
    SCJbSetUint(js, "flow_id", flow_id);
    if (f->parent_id) {
        SCJbSetUint(js, "parent_id", f->parent_id);
    }
}

void JSONFormatAndAddMACAddr(SCJsonBuilder *js, const char *key, const uint8_t *val, bool is_array)
{
    char eth_addr[19];
    (void) snprintf(eth_addr, 19, "%02x:%02x:%02x:%02x:%02x:%02x",
                    val[0], val[1], val[2], val[3], val[4], val[5]);
    if (is_array) {
        SCJbAppendString(js, eth_addr);
    } else {
        SCJbSetString(js, key, eth_addr);
    }
}

/* only required to traverse the MAC address set */
typedef struct JSONMACAddrInfo {
    SCJsonBuilder *src, *dst;
} JSONMACAddrInfo;

static int MacSetIterateToJSON(uint8_t *val, MacSetSide side, void *data)
{
    JSONMACAddrInfo *info = (JSONMACAddrInfo*) data;
    if (side == MAC_SET_DST) {
        JSONFormatAndAddMACAddr(info->dst, NULL, val, true);
    } else {
        JSONFormatAndAddMACAddr(info->src, NULL, val, true);
    }
    return 0;
}

static int CreateJSONEther(
        SCJsonBuilder *js, const Packet *p, const Flow *f, enum SCOutputJsonLogDirection dir)
{
    if (p != NULL) {
        /* this is a packet context, so we need to add scalar fields */
        if (PacketIsEthernet(p)) {
            const EthernetHdr *ethh = PacketGetEthernet(p);
            SCJbOpenObject(js, "ether");
            SCJbSetUint(js, "ether_type", SCNtohs(ethh->eth_type));
            const uint8_t *src;
            const uint8_t *dst;
            switch (dir) {
                case LOG_DIR_FLOW_TOSERVER:
                    // fallthrough
                case LOG_DIR_FLOW:
                    if (PKT_IS_TOCLIENT(p)) {
                        src = ethh->eth_dst;
                        dst = ethh->eth_src;
                    } else {
                        src = ethh->eth_src;
                        dst = ethh->eth_dst;
                    }
                    break;
                case LOG_DIR_FLOW_TOCLIENT:
                    if (PKT_IS_TOSERVER(p)) {
                        src = ethh->eth_dst;
                        dst = ethh->eth_src;
                    } else {
                        src = ethh->eth_src;
                        dst = ethh->eth_dst;
                    }
                    break;
                case LOG_DIR_PACKET:
                default:
                    src = ethh->eth_src;
                    dst = ethh->eth_dst;
                    break;
            }
            JSONFormatAndAddMACAddr(js, "src_mac", src, false);
            JSONFormatAndAddMACAddr(js, "dest_mac", dst, false);
            SCJbClose(js);
        } else if (f != NULL) {
            /* When pseudopackets do not have associated ethernet metadata,
               use the first set of mac addresses stored with their flow.
               The first set of macs should come from the flow's first packet,
               providing the most fitting representation of the event's ethernet. */
            MacSet *ms = SCFlowGetStorageById(f, MacSetGetFlowStorageID());
            if (ms != NULL && MacSetSize(ms) > 0) {
                uint8_t *src = MacSetGetFirst(ms, MAC_SET_SRC);
                uint8_t *dst = MacSetGetFirst(ms, MAC_SET_DST);
                if (dst != NULL && src != NULL) {
                    SCJbOpenObject(js, "ether");
                    JSONFormatAndAddMACAddr(js, "src_mac", src, false);
                    JSONFormatAndAddMACAddr(js, "dest_mac", dst, false);
                    SCJbClose(js);
                }
            }
        }
    } else if (f != NULL) {
        /* we are creating an ether object in a flow context, so we need to
           append to arrays */
        MacSet *ms = SCFlowGetStorageById(f, MacSetGetFlowStorageID());
        if (ms != NULL && MacSetSize(ms) > 0) {
            SCJbOpenObject(js, "ether");
            JSONMACAddrInfo info;
            info.dst = SCJbNewArray();
            info.src = SCJbNewArray();
            int ret = MacSetForEach(ms, MacSetIterateToJSON, &info);
            if (unlikely(ret != 0)) {
                /* should not happen, JSONFlowAppendMACAddrs is sane */
                SCJbFree(info.dst);
                SCJbFree(info.src);
                SCJbClose(js);
                return ret;
            }
            SCJbClose(info.dst);
            SCJbClose(info.src);
            /* case is handling netflow too so may need to revert */
            if (dir == LOG_DIR_FLOW_TOCLIENT) {
                SCJbSetObject(js, "dest_macs", info.src);
                SCJbSetObject(js, "src_macs", info.dst);
            } else {
                DEBUG_VALIDATE_BUG_ON(dir != LOG_DIR_FLOW_TOSERVER && dir != LOG_DIR_FLOW);
                SCJbSetObject(js, "dest_macs", info.dst);
                SCJbSetObject(js, "src_macs", info.src);
            }
            SCJbFree(info.dst);
            SCJbFree(info.src);
            SCJbClose(js);
        }
    }
    return 0;
}

SCJsonBuilder *CreateEveHeader(const Packet *p, enum SCOutputJsonLogDirection dir,
        const char *event_type, JsonAddrInfo *addr, OutputJsonCtx *eve_ctx)
{
    char timebuf[64];
    const Flow *f = (const Flow *)p->flow;

    SCJsonBuilder *js = SCJbNewObject();
    if (unlikely(js == NULL)) {
        return NULL;
    }

    CreateIsoTimeString(p->ts, timebuf, sizeof(timebuf));

    SCJbSetString(js, "timestamp", timebuf);

    CreateEveFlowId(js, f);

    /* sensor id */
    if (eve_ctx != NULL && eve_ctx->sensor_id >= 0) {
        SCJbSetUint(js, "sensor_id", eve_ctx->sensor_id);
    }

    /* input interface */
    LiveDevice *dev = LiveDeviceGetById(p->livedev_id);
    if (dev) {
        SCJbSetString(js, "in_iface", dev->dev);
    }

    /* pcap_cnt */
    uint64_t pcap_cnt = PcapPacketCntGet(p);
    if (pcap_cnt != 0) {
        SCJbSetUint(js, "pcap_cnt", pcap_cnt);
    }

    if (event_type) {
        SCJbSetString(js, "event_type", event_type);
    }

    /* vlan */
    if (p->vlan_idx > 0) {
        SCJbOpenArray(js, "vlan");
        SCJbAppendUint(js, p->vlan_id[0]);
        if (p->vlan_idx > 1) {
            SCJbAppendUint(js, p->vlan_id[1]);
        }
        if (p->vlan_idx > 2) {
            SCJbAppendUint(js, p->vlan_id[2]);
        }
        SCJbClose(js);
    }

    /* 5-tuple */
    JsonAddrInfo addr_info = json_addr_info_zero;
    if (addr == NULL) {
        JsonAddrInfoInit(p, dir, &addr_info, &eve_ctx->cfg);
        addr = &addr_info;
    }
    if (addr->src_ip[0] != '\0') {
        SCJbSetString(js, "src_ip", addr->src_ip);
    }
    if (addr->log_port) {
        SCJbSetUint(js, "src_port", addr->sp);
    }
    if (addr->dst_ip[0] != '\0') {
        SCJbSetString(js, "dest_ip", addr->dst_ip);
    }
    if (addr->log_port) {
        SCJbSetUint(js, "dest_port", addr->dp);
    }
    if (addr->proto[0] != '\0') {
        SCJbSetString(js, "proto", addr->proto);
    }

    /* ip version */
    if (PacketIsIPv4(p)) {
        SCJbSetUint(js, "ip_v", 4);
    } else if (PacketIsIPv6(p)) {
        SCJbSetUint(js, "ip_v", 6);
    }

    /* icmp */
    switch (p->proto) {
        case IPPROTO_ICMP:
            if (PacketIsICMPv4(p)) {
                SCJbSetUint(js, "icmp_type", p->icmp_s.type);
                SCJbSetUint(js, "icmp_code", p->icmp_s.code);
            }
            break;
        case IPPROTO_ICMPV6:
            if (PacketIsICMPv6(p)) {
                SCJbSetUint(js, "icmp_type", PacketGetICMPv6(p)->type);
                SCJbSetUint(js, "icmp_code", PacketGetICMPv6(p)->code);
            }
            break;
        case IPPROTO_IGMP:
            if (PacketIsIGMP(p)) {
                SCLogDebug("rgmp %s", BOOL2STR(p->l4.vars.igmp.rgmp));
                if (!p->l4.vars.igmp.rgmp) {
                    SCJbOpenObject(js, "igmp");
                    SCJbSetUint(js, "type", PacketGetIGMP(p)->type);
                    SCJbSetUint(js, "version", p->l4.vars.igmp.version);
                    SCJbClose(js);
                } else {
                    SCJbOpenObject(js, "rgmp");
                    SCJbSetUint(js, "type", PacketGetIGMP(p)->type);
                    SCJbClose(js);
                }
            }
            break;
        case IPPROTO_SCTP:
            if (PacketIsSCTP(p)) {
                SCJbOpenObject(js, "sctp");
                SCJbSetUint(js, "vtag", SCTP_GET_RAW_VTAG(PacketGetSCTP(p)));
                SCJbSetUint(js, "chunk_cnt", p->l4.vars.sctp.chunk_cnt);
                const uint8_t cnt = p->l4.vars.sctp.tracked_chunk_cnt;
                SCJbOpenArray(js, "chunk_types");
                for (uint8_t i = 0; i < cnt; i++) {
                    const char *name = SCSctpChunkTypeToString(p->l4.vars.sctp.chunk_types[i]);
                    if (name) {
                        SCJbAppendString(js, name);
                    } else {
                        char unknown[16];
                        snprintf(unknown, sizeof(unknown), "unknown(%u)",
                                p->l4.vars.sctp.chunk_types[i]);
                        SCJbAppendString(js, unknown);
                    }
                }
                SCJbClose(js);
                SCJbSetBool(js, "has_init", p->l4.vars.sctp.has_init);
                SCJbSetBool(js, "has_init_ack", p->l4.vars.sctp.has_init_ack);
                SCJbSetBool(js, "has_data", p->l4.vars.sctp.has_data);
                SCJbSetBool(js, "has_abort", p->l4.vars.sctp.has_abort);
                SCJbClose(js);
            }
            break;
    }

    SCJbSetString(js, "pkt_src", PktSrcToString(p->pkt_src));

    if (eve_ctx != NULL) {
        EveAddCommonOptions(&eve_ctx->cfg, p, f, js, dir);
    }

    return js;
}

SCJsonBuilder *CreateEveHeaderWithTxId(const Packet *p, enum SCOutputJsonLogDirection dir,
        const char *event_type, JsonAddrInfo *addr, uint64_t tx_id, OutputJsonCtx *eve_ctx)
{
    SCJsonBuilder *js = CreateEveHeader(p, dir, event_type, addr, eve_ctx);
    if (unlikely(js == NULL))
        return NULL;

    /* tx id for correlation with other events */
    SCJbSetUint(js, "tx_id", tx_id);

    return js;
}

int OutputJSONMemBufferCallback(const char *str, size_t size, void *data)
{
    OutputJSONMemBufferWrapper *wrapper = data;
    MemBuffer **memb = wrapper->buffer;

    if (MEMBUFFER_OFFSET(*memb) + size >= MEMBUFFER_SIZE(*memb)) {
        MemBufferExpand(memb, wrapper->expand_by);
    }

    DEBUG_VALIDATE_BUG_ON(size > UINT32_MAX);
    MemBufferWriteRaw((*memb), (const uint8_t *)str, (uint32_t)size);
    return 0;
}

bool OutputJsonAttachThread(ThreadVars *tv, OutputJsonThreadCtx *thread)
{
    OutputJsonCtx *ctx = thread->ctx;
    if (ctx->reload_conf == NULL) {
        thread->file_ctx = LogFileEnsureExists(tv->id, ctx->file_ctx);
        return thread->file_ctx != NULL;
    }

    thread->thread_id = tv->id;
    thread->system_thread_id = SCGetThreadIdLong();
    SCRWLockWRLock(&eve_reload_lock);
    if (ctx->file_ctx != NULL) {
        thread->file_ctx = LogFileEnsureExists(tv->id, ctx->file_ctx);
        if (thread->file_ctx == NULL) {
            SCRWLockUnlock(&eve_reload_lock);
            return false;
        }
    }
    TAILQ_INSERT_TAIL(&ctx->reload_threads, thread, reload_entry);
    SCRWLockUnlock(&eve_reload_lock);
    return true;
}

void OutputJsonDetachThread(OutputJsonThreadCtx *thread)
{
    if (thread->ctx->reload_conf != NULL) {
        SCRWLockWRLock(&eve_reload_lock);
        TAILQ_REMOVE(&thread->ctx->reload_threads, thread, reload_entry);
        SCRWLockUnlock(&eve_reload_lock);
    }
}

static bool OutputJsonBeginWrite(const OutputJsonThreadCtx *thread)
{
    if (thread->ctx->reload_conf == NULL)
        return true;

    SCRWLockRDLock(&eve_reload_lock);
    if (thread->ctx->enabled)
        return true;

    SCRWLockUnlock(&eve_reload_lock);
    return false;
}

static void OutputJsonEndWrite(const OutputJsonThreadCtx *thread)
{
    if (thread->ctx->reload_conf != NULL)
        SCRWLockUnlock(&eve_reload_lock);
}

int OutputJSONBuffer(json_t *js, OutputJsonThreadCtx *ctx)
{
    if (!OutputJsonBeginWrite(ctx))
        return 0;

    LogFileCtx *file_ctx = ctx->file_ctx;
    MemBuffer **buffer = &ctx->buffer;
    if (file_ctx->sensor_name) {
        json_object_set_new(js, "host",
                            json_string(file_ctx->sensor_name));
    }

    if (file_ctx->is_pcap_offline) {
        json_object_set_new(js, "pcap_filename", json_string(PcapFileGetFilename()));
    }

    if (file_ctx->prefix) {
        MemBufferWriteRaw((*buffer), (const uint8_t *)file_ctx->prefix, file_ctx->prefix_len);
    }

    OutputJSONMemBufferWrapper wrapper = {
        .buffer = buffer,
        .expand_by = JSON_OUTPUT_BUFFER_SIZE
    };

    int r = json_dump_callback(js, OutputJSONMemBufferCallback, &wrapper,
            file_ctx->json_flags);
    if (r == 0)
        LogFileWrite(file_ctx, *buffer);
    MemBufferReset(*buffer);
    OutputJsonEndWrite(ctx);
    return 0;
}

static void OutputJsonBuilderWrite(
        ThreadVars *tv, const Packet *p, Flow *f, SCJsonBuilder *js, OutputJsonThreadCtx *ctx)
{
    LogFileCtx *file_ctx = ctx->file_ctx;
    MemBuffer **buffer = &ctx->buffer;
    if (file_ctx->sensor_name) {
        SCJbSetString(js, "host", file_ctx->sensor_name);
    }

    if (file_ctx->is_pcap_offline) {
        SCJbSetString(js, "pcap_filename", PcapFileGetFilename());
    }

    SCEveRunCallbacks(tv, p, f, js);

    SCJbClose(js);

    MemBufferReset(*buffer);

    if (file_ctx->prefix) {
        MemBufferWriteRaw((*buffer), (const uint8_t *)file_ctx->prefix, file_ctx->prefix_len);
    }

    size_t jslen = SCJbLen(js);
    DEBUG_VALIDATE_BUG_ON(SCJbLen(js) > UINT32_MAX);
    size_t remaining = MEMBUFFER_SIZE(*buffer) - MEMBUFFER_OFFSET(*buffer);
    if (jslen >= remaining) {
        size_t expand_by = jslen + 1 - remaining;
        if (MemBufferExpand(buffer, (uint32_t)expand_by) < 0) {
            if (!ctx->too_large_warning) {
                /* Log a warning once, and include enough of the log
                 * message to hopefully identify the event_type. */
                char partial[120];
                size_t partial_len = MIN(sizeof(partial), jslen);
                memcpy(partial, SCJbPtr(js), partial_len - 1);
                partial[partial_len - 1] = '\0';
                SCLogWarning("Formatted JSON EVE record too large, will be dropped: %s", partial);
                ctx->too_large_warning = true;
            }
            return;
        }
    }

    MemBufferWriteRaw((*buffer), SCJbPtr(js), (uint32_t)jslen);
    LogFileWrite(file_ctx, *buffer);
}

void OutputJsonBuilderBuffer(
        ThreadVars *tv, const Packet *p, Flow *f, SCJsonBuilder *js, OutputJsonThreadCtx *ctx)
{
    if (OutputJsonBeginWrite(ctx)) {
        OutputJsonBuilderWrite(tv, p, f, js, ctx);
        OutputJsonEndWrite(ctx);
    }
}

static inline enum LogFileType FileTypeFromConf(const char *typestr)
{
    enum LogFileType log_filetype = LOGFILE_TYPE_NOTSET;

    if (typestr == NULL) {
        log_filetype = LOGFILE_TYPE_FILE;
    } else if (strcmp(typestr, "file") == 0 || strcmp(typestr, "regular") == 0) {
        log_filetype = LOGFILE_TYPE_FILE;
    } else if (strcmp(typestr, "unix_dgram") == 0) {
        log_filetype = LOGFILE_TYPE_UNIX_DGRAM;
    } else if (strcmp(typestr, "unix_stream") == 0) {
        log_filetype = LOGFILE_TYPE_UNIX_STREAM;
    } else if (strcmp(typestr, "redis") == 0) {
#ifdef HAVE_LIBHIREDIS
        log_filetype = LOGFILE_TYPE_REDIS;
#else
        SCLogError("redis JSON output option is not compiled");
#endif
    }
    SCLogDebug("type %s, file type value %d", typestr, log_filetype);
    return log_filetype;
}

static int LogFileTypePrepare(LogFileCtx *file_ctx, SCEveFileType *filetype,
        enum LogFileType log_filetype, SCConfNode *conf)
{

    if (log_filetype == LOGFILE_TYPE_FILE || log_filetype == LOGFILE_TYPE_UNIX_DGRAM ||
            log_filetype == LOGFILE_TYPE_UNIX_STREAM) {
        if (SCConfLogOpenGeneric(conf, file_ctx, DEFAULT_LOG_FILENAME, 1) < 0) {
            return -1;
        }
    }
#ifdef HAVE_LIBHIREDIS
    else if (log_filetype == LOGFILE_TYPE_REDIS) {
        SCLogRedisInit();
        file_ctx->type = LOGFILE_TYPE_REDIS;
        SCConfNode *redis_node = SCConfNodeLookupChild(conf, "redis");
        if (!file_ctx->sensor_name) {
            char hostname[1024];
            gethostname(hostname, 1023);
            file_ctx->sensor_name = SCStrdup(hostname);
        }
        if (file_ctx->sensor_name == NULL) {
            return -1;
        }

        if (SCConfLogOpenRedis(redis_node, file_ctx) < 0) {
            return -1;
        }
    }
#endif
    else if (log_filetype == LOGFILE_TYPE_FILETYPE) {
        if (file_ctx->threaded) {
            /* Prepare for threaded log output. */
            if (!SCLogOpenThreadedFile(NULL, NULL, file_ctx)) {
                return -1;
            }
        }
        if (filetype->Init(conf, file_ctx->threaded, &file_ctx->filetype.init_data) < 0) {
            return -1;
        }
        if (filetype->ThreadInit) {
            if (filetype->ThreadInit(file_ctx->filetype.init_data, 0,
                        &file_ctx->filetype.thread_data) < 0) {
                filetype->Deinit(file_ctx->filetype.init_data);
                return -1;
            }
        }
        file_ctx->filetype.filetype = filetype;
    }

    return 0;
}

static LogFileCtx *OutputJsonOpenFile(OutputJsonCtx *ctx, SCConfNode *conf)
{
    LogFileCtx *file_ctx = LogFileNewCtx();
    if (file_ctx == NULL)
        return NULL;
    if (conf == NULL)
        return file_ctx;

    const char *sensor_name = SCConfNodeLookupChildValue(conf, "sensor-name");
    if (sensor_name == NULL)
        (void)SCConfGet("sensor-name", &sensor_name);
    if (sensor_name != NULL) {
        file_ctx->sensor_name = SCStrdup(sensor_name);
        if (file_ctx->sensor_name == NULL)
            goto error;
    }

    const char *prefix = SCConfNodeLookupChildValue(conf, "prefix");
    if (prefix != NULL) {
        file_ctx->prefix = SCStrdup(prefix);
        if (file_ctx->prefix == NULL)
            goto error;
        file_ctx->prefix_len = (uint32_t)strlen(prefix);
    }

    file_ctx->threaded = SCConfNodeChildValueIsTrue(conf, "threaded");
    if (LogFileTypePrepare(file_ctx, ctx->filetype, ctx->json_out, conf) < 0)
        goto error;

    file_ctx->type = ctx->json_out;
    file_ctx->is_pcap_offline = SCConfNodeChildValueIsTrue(conf, "pcap-file") &&
            (SCRunmodeGet() == RUNMODE_PCAP_FILE || SCRunmodeGet() == RUNMODE_UNIX_SOCKET);
    return file_ctx;

error:
    if (file_ctx->threads == NULL)
        file_ctx->threaded = false;
    LogFileFreeCtx(file_ctx);
    return NULL;
}

static OutputInitResult OutputJsonInit(SCConfNode *conf, bool enabled)
{
    OutputInitResult result = { NULL, false };
    OutputJsonCtx *json_ctx = SCCalloc(1, sizeof(*json_ctx));
    if (unlikely(json_ctx == NULL))
        return result;

    OutputCtx *output_ctx = SCCalloc(1, sizeof(*output_ctx));
    if (unlikely(output_ctx == NULL)) {
        goto error_exit;
    }

    output_ctx->data = json_ctx;
    output_ctx->DeInit = OutputJsonDeInitCtx;
    json_ctx->sensor_id = -1;

    if (conf) {
        const char *output_s = SCConfNodeLookupChildValue(conf, "filetype");
        // Backwards compatibility
        if (output_s == NULL) {
            output_s = SCConfNodeLookupChildValue(conf, "type");
        }

        json_ctx->json_out = FileTypeFromConf(output_s);
        if (json_ctx->json_out == LOGFILE_TYPE_NOTSET) {
            json_ctx->filetype = SCEveFindFileType(output_s);
            if (json_ctx->filetype == NULL) {
                SCLogError("Invalid JSON output option: %s", output_s);
                goto error_exit;
            }
            json_ctx->json_out = LOGFILE_TYPE_FILETYPE;
        }

        const SCConfNode *compress_ipv6 = SCConfNodeLookupChild(conf, "ipv6-compress");
        if (compress_ipv6 && compress_ipv6->val && SCConfValIsTrue(compress_ipv6->val)) {
            SCLogConfig("Will compress IPv6 addresses in EVE output per RFC 5952");
            json_ctx->cfg.compress_ipv6 = true;
        } else {
            json_ctx->cfg.compress_ipv6 = false;
        }

        if (SCConfNodeLookupChildValue(conf, "sensor-name") != NULL) {
            SCLogWarning("Found deprecated eve-log setting \"sensor-name\". "
                         "Please set sensor-name globally.");
        }

        const char *sensor_id_s = SCConfNodeLookupChildValue(conf, "sensor-id");
        if (sensor_id_s != NULL) {
            uint64_t sensor_id;
            if (StringParseUint64(&sensor_id, 10, 0, sensor_id_s) < 0 || sensor_id > INT64_MAX) {
                SCLogError("Invalid EVE sensor-id: %s", sensor_id_s);
                goto error_exit;
            }
            json_ctx->sensor_id = (int64_t)sensor_id;
        }

        /* Check if top-level metadata should be logged. */
        const SCConfNode *metadata = SCConfNodeLookupChild(conf, "metadata");
        if (metadata && metadata->val && SCConfValIsFalse(metadata->val)) {
            SCLogConfig("Disabling eve metadata logging.");
            json_ctx->cfg.include_metadata = false;
        } else {
            json_ctx->cfg.include_metadata = true;
        }

        /* Check if ethernet information should be logged. */
        const SCConfNode *ethernet = SCConfNodeLookupChild(conf, "ethernet");
        if (ethernet && ethernet->val && SCConfValIsTrue(ethernet->val)) {
            SCLogConfig("Enabling Ethernet MAC address logging.");
            json_ctx->cfg.include_ethernet = true;
        } else {
            json_ctx->cfg.include_ethernet = false;
        }

        const SCConfNode *suriver = SCConfNodeLookupChild(conf, "suricata-version");
        if (suriver && suriver->val && SCConfValIsTrue(suriver->val)) {
            SCLogConfig("Enabling Suricata version logging.");
            json_ctx->cfg.include_suricata_version = true;
        } else {
            json_ctx->cfg.include_suricata_version = false;
        }

        /* See if we want to enable the community id */
        const SCConfNode *community_id = SCConfNodeLookupChild(conf, "community-id");
        if (community_id && community_id->val && SCConfValIsTrue(community_id->val)) {
            SCLogConfig("Enabling eve community_id logging.");
            json_ctx->cfg.include_community_id = true;
        } else {
            json_ctx->cfg.include_community_id = false;
        }
        const char *cid_seed = SCConfNodeLookupChildValue(conf, "community-id-seed");
        if (cid_seed != NULL) {
            if (StringParseUint16(&json_ctx->cfg.community_id_seed,
                        10, 0, cid_seed) < 0)
            {
                SCLogError("Invalid EVE community-id-seed: %s", cid_seed);
                goto error_exit;
            }
        }

        /* Do we have a global eve xff configuration? */
        const SCConfNode *xff = SCConfNodeLookupChild(conf, "xff");
        if (xff != NULL) {
            json_ctx->xff_cfg = SCCalloc(1, sizeof(HttpXFFCfg));
            if (likely(json_ctx->xff_cfg != NULL)) {
                HttpXFFGetCfg(conf, json_ctx->xff_cfg);
            }
        }

    }

    if (enabled) {
        json_ctx->file_ctx = OutputJsonOpenFile(json_ctx, conf);
        if (json_ctx->file_ctx == NULL)
            goto error_exit;
    }
    json_ctx->enabled = enabled;
    SCLogDebug("returning output_ctx %p", output_ctx);

    result.ctx = output_ctx;
    result.ok = true;
    return result;

error_exit:
    SCFree(json_ctx->xff_cfg);
    SCFree(json_ctx);

    if (output_ctx) {
        SCFree(output_ctx);
    }
    return result;
}

OutputInitResult OutputJsonInitCtx(SCConfNode *conf)
{
    return OutputJsonInit(conf, true);
}

OutputInitResult OutputJsonInitReloadable(SCConfNode *conf, bool enabled)
{
    OutputInitResult result = OutputJsonInit(conf, enabled);
    if (result.ok) {
        OutputJsonCtx *ctx = result.ctx->data;
        ctx->reload_conf = conf;
        TAILQ_INIT(&ctx->reload_threads);
        TAILQ_INSERT_TAIL(&eve_reload_instances, ctx, reload_entry);
    }
    return result;
}

static bool EveConfigMatches(const SCConfNode *old, const SCConfNode *new, bool instance)
{
    if (new == NULL || old->is_seq != new->is_seq ||
            (old->val == NULL) != (new->val == NULL) ||
            (old->val != NULL && strcmp(old->val, new->val) != 0)) {
        return false;
    }

    size_t old_count = 0;
    SCConfNode *child;
    TAILQ_FOREACH (child, &old->head, next) {
        if (instance && strcmp(child->name, "enabled") == 0)
            continue;
        if (!EveConfigMatches(child, SCConfNodeLookupChild(new, child->name), false))
            return false;
        old_count++;
    }

    size_t new_count = 0;
    TAILQ_FOREACH (child, &new->head, next) {
        if (!instance || strcmp(child->name, "enabled") != 0)
            new_count++;
    }
    return old_count == new_count;
}

typedef struct EveReloadChange_ {
    OutputJsonCtx *ctx;
    LogFileCtx *file_ctx;
    bool enabled;
} EveReloadChange;

const char *OutputJsonReload(const SCConfNode *outputs)
{
    if (outputs != NULL && !SCConfNodeIsSequence(outputs))
        return "outputs must be a sequence";

    size_t count = 0;
    OutputJsonCtx *ctx;
    TAILQ_FOREACH (ctx, &eve_reload_instances, reload_entry)
        count++;

    EveReloadChange *changes = SCCalloc(count != 0 ? count : 1, sizeof(*changes));
    if (changes == NULL)
        return "cannot allocate EVE reload state";

    const char *error = NULL;
    size_t i = 0;
    ctx = TAILQ_FIRST(&eve_reload_instances);
    SCConfNode *item = outputs == NULL ? NULL : TAILQ_FIRST(&outputs->head);
    for (; item != NULL; item = TAILQ_NEXT(item, next)) {
        if (item->val == NULL || strcmp(item->val, "eve-log") != 0)
            continue;
        const SCConfNode *conf = SCConfNodeLookupChild(item, "eve-log");
        if (ctx == NULL || !EveConfigMatches(ctx->reload_conf, conf, true)) {
            error = "reload supports only enabled switches on configured EVE instances";
            goto done;
        }
        const SCConfNode *enabled = SCConfNodeLookupChild(conf, "enabled");
        if (enabled != NULL && (enabled->val == NULL || SCConfNodeHasChildren(enabled) ||
                    (!SCConfValIsTrue(enabled->val) && !SCConfValIsFalse(enabled->val)))) {
            error = "invalid EVE enabled value";
            goto done;
        }
        changes[i].ctx = ctx;
        changes[i++].enabled = enabled != NULL && SCConfValIsTrue(enabled->val);
        ctx = TAILQ_NEXT(ctx, reload_entry);
    }
    if (i != count) {
        error = "reload supports only enabled switches on configured EVE instances";
        goto done;
    }

    SCRWLockWRLock(&eve_reload_lock);
    for (i = 0; i < count; i++) {
        EveReloadChange *change = &changes[i];
        ctx = change->ctx;
        if (!change->enabled || ctx->file_ctx != NULL)
            continue;

        const char *append = SCConfNodeLookupChildValue(ctx->reload_conf, "append");
        if (ctx->json_out == LOGFILE_TYPE_FILE && append != NULL && !SCConfValIsTrue(append)) {
            error = "enabling a regular EVE destination requires append mode";
            goto rollback;
        }
        change->file_ctx = OutputJsonOpenFile(ctx, ctx->reload_conf);
        if (change->file_ctx == NULL || !LogFileReloadReady(change->file_ctx)) {
            error = "cannot open EVE destination";
            goto rollback;
        }

        OutputJsonThreadCtx *thread;
        TAILQ_FOREACH (thread, &ctx->reload_threads, reload_entry) {
            thread->reload_file_ctx = LogFileEnsureExistsForThread(
                    thread->thread_id, thread->system_thread_id, change->file_ctx);
            if (thread->reload_file_ctx == NULL) {
                error = "cannot open threaded EVE destination";
                goto rollback;
            }
        }
    }

    for (i = 0; i < count; i++) {
        EveReloadChange *change = &changes[i];
        ctx = change->ctx;
        if (change->enabled || !ctx->enabled)
            continue;
        if (LogFileFlushDestination(ctx->file_ctx) < 0) {
            error = "cannot flush EVE destination";
            goto rollback;
        }
        if (ctx->file_ctx->threaded) {
            OutputJsonThreadCtx *thread;
            TAILQ_FOREACH (thread, &ctx->reload_threads, reload_entry) {
                if (LogFileFlushRegular(thread->file_ctx) < 0) {
                    error = "cannot flush threaded EVE destination";
                    goto rollback;
                }
            }
        }
    }

    /* No EVE writer can see a partially applied set of switches. */
    for (i = 0; i < count; i++) {
        EveReloadChange *change = &changes[i];
        ctx = change->ctx;
        if (change->file_ctx != NULL) {
            ctx->file_ctx = change->file_ctx;
            change->file_ctx = NULL;
            OutputJsonThreadCtx *thread;
            TAILQ_FOREACH (thread, &ctx->reload_threads, reload_entry) {
                thread->file_ctx = thread->reload_file_ctx;
                thread->reload_file_ctx = NULL;
            }
        }
        ctx->enabled = change->enabled;
    }

rollback:
    for (i = 0; i < count; i++) {
        if (changes[i].file_ctx != NULL) {
            OutputJsonThreadCtx *thread;
            TAILQ_FOREACH (thread, &changes[i].ctx->reload_threads, reload_entry)
                thread->reload_file_ctx = NULL;
            LogFileFreeCtx(changes[i].file_ctx);
        }
    }
    SCRWLockUnlock(&eve_reload_lock);
done:
    SCFree(changes);
    return error;
}

static void OutputJsonDeInitCtx(OutputCtx *output_ctx)
{
    OutputJsonCtx *json_ctx = (OutputJsonCtx *)output_ctx->data;
    if (json_ctx->reload_conf != NULL) {
        DEBUG_VALIDATE_BUG_ON(!TAILQ_EMPTY(&json_ctx->reload_threads));
        TAILQ_REMOVE(&eve_reload_instances, json_ctx, reload_entry);
    }
    LogFileCtx *logfile_ctx = json_ctx->file_ctx;
    if (logfile_ctx != NULL && logfile_ctx->dropped) {
        SCLogWarning("%" PRIu64 " events were dropped due to slow or "
                     "disconnected socket",
                logfile_ctx->dropped);
    }
    if (json_ctx->xff_cfg != NULL) {
        SCFree(json_ctx->xff_cfg);
    }
    LogFileFreeCtx(logfile_ctx);
    SCFree(json_ctx);
    SCFree(output_ctx);
}
