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
#include "decode.h"
#include "flow.h"
#include "output-json-ocsf.h"
#include "output-ocsf.h"
#include "output-ocsf-sessions.h"
#include "rust.h"

enum {
    OCSF_SSH_CLASS_ID = 4007,
    OCSF_SSH_TRAFFIC_ID = 6,
    OCSF_HASSH_ALGORITHM_ID = 20,
    OCSF_HEX_ENCODING_ID = 1,
    OCSF_RDP_CLASS_ID = 4005,
};

static void SetString(SCJsonBuilder *js, const char *name, const json_t *value)
{
    const size_t len = json_string_length(value);
    if (len > 0 && len <= UINT32_MAX) {
        SCJbSetStringFromBytes(js, name, (const uint8_t *)json_string_value(value), (uint32_t)len);
    }
}

static void CopyString(
        SCJsonBuilder *js, const char *name, const json_t *source, const char *field)
{
    SetString(js, name, json_object_get(source, field));
}

static void CopyInteger(
        SCJsonBuilder *js, const char *name, const json_t *source, const char *field)
{
    const json_t *value = json_object_get(source, field);
    if (json_is_integer(value)) {
        SCJbSetInt(js, name, json_integer_value(value));
    }
}

static void CopyStringArray(SCJsonBuilder *js, const char *name, const json_t *values)
{
    if (json_array_size(values) == 0) {
        return;
    }
    SCJbOpenArray(js, name);
    size_t index;
    json_t *value;
    json_array_foreach (values, index, value) {
        const size_t len = json_string_length(value);
        if (len > 0 && len <= UINT32_MAX) {
            SCJbAppendStringFromBytes(
                    js, (const uint8_t *)json_string_value(value), (uint32_t)len);
        }
    }
    SCJbClose(js);
}

static SCJsonBuilder *FinishEvent(SCJsonBuilder *js)
{
    if (!SCJbClose(js)) {
        SCJbFree(js);
        return NULL;
    }
    return js;
}

static void AddHassh(SCJsonBuilder *js, const char *key, const json_t *endpoint)
{
    const json_t *hassh = json_object_get(endpoint, "hassh");
    const json_t *hash = json_object_get(hassh, "hash");
    if (json_string_length(hash) == 0) {
        return;
    }
    SCJbOpenObject(js, key);
    CopyString(js, "algorithm", hassh, "string");
    SCJbOpenObject(js, "fingerprint");
    SCJbSetUint(js, "algorithm_id", OCSF_HASSH_ALGORITHM_ID);
    SCJbSetUint(js, "encoding_id", OCSF_HEX_ENCODING_ID);
    SetString(js, "value", hash);
    SCJbClose(js);
    SCJbClose(js);
}

SCJsonBuilder *OCSFSshBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    SCJsonBuilder *source = SCJbNewObject();
    if (source == NULL) {
        return NULL;
    }
    if (!SCSshLogJson(tx, source)) {
        SCJbFree(source);
        return NULL;
    }
    json_t *record = OCSFBuilderToJson(source);
    if (record == NULL) {
        return NULL;
    }

    /* EVE records the observed handshake, with no SSH authentication outcome. */
    SCJsonBuilder *js =
            OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "ssh", OCSF_SSH_CLASS_ID, OCSF_SSH_TRAFFIC_ID);
    if (js == NULL) {
        json_decref(record);
        return NULL;
    }
    const json_t *ssh = json_object_get(record, "ssh");
    const json_t *client = json_object_get(ssh, "client");
    const json_t *server = json_object_get(ssh, "server");
    const json_t *client_version = json_object_get(client, "proto_version");
    const json_t *server_version = json_object_get(server, "proto_version");
    if (json_string_length(server_version) == 0 || json_equal(client_version, server_version)) {
        SetString(js, "protocol_ver", client_version);
    } else if (json_string_length(client_version) == 0) {
        SetString(js, "protocol_ver", server_version);
    }
    AddHassh(js, "client_hassh", client);
    AddHassh(js, "server_hassh", server);

    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    SetString(js, "ssh_client_protocol_version", client_version);
    SetString(js, "ssh_server_protocol_version", server_version);
    CopyString(js, "ssh_client_software_version", client, "software_version");
    CopyString(js, "ssh_server_software_version", server, "software_version");
    CopyString(js, "ssh_client_error", client, "error");
    CopyString(js, "ssh_server_error", server, "error");
    CopyString(js, "ssh_client_state", client, "state");
    CopyString(js, "ssh_server_state", server, "state");
    SCJbClose(js);
    json_decref(record);
    return FinishEvent(js);
}

/* The RDP EVE event types correspond to activities defined by OCSF. */
static uint32_t RdpActivityId(const char *name)
{
    static const char *const events[] = {
        "initial_request",
        "initial_response",
        "connect_request",
        "connect_response",
        "tls_handshake",
    };
    if (name != NULL) {
        for (uint32_t index = 0; index < ARRAY_SIZE(events); index++) {
            if (strcmp(name, events[index]) == 0) {
                return index + 1;
            }
        }
    }
    return 0;
}

static void AddRdpClient(SCJsonBuilder *js, const json_t *client)
{
    const char *version = json_string_value(json_object_get(client, "version"));
    if (version != NULL && strcmp(version, "unknown") != 0) {
        SCJbSetString(js, "protocol_ver", version);
    }
    if (json_string_length(json_object_get(client, "client_name")) > 0) {
        SCJbOpenObject(js, "device");
        SCJbSetUint(js, "type_id", 0);
        CopyString(js, "name", client, "client_name");
        SCJbClose(js);
    }
    if (json_object_get(client, "desktop_width") != NULL ||
            json_object_get(client, "desktop_height") != NULL ||
            json_object_get(client, "color_depth") != NULL) {
        SCJbOpenObject(js, "remote_display");
        CopyInteger(js, "physical_width", client, "desktop_width");
        CopyInteger(js, "physical_height", client, "desktop_height");
        CopyInteger(js, "color_depth", client, "color_depth");
        SCJbClose(js);
    }
    if (json_object_get(client, "keyboard_layout") != NULL ||
            json_object_get(client, "keyboard_type") != NULL ||
            json_object_get(client, "keyboard_subtype") != NULL ||
            json_object_get(client, "function_keys") != NULL ||
            json_object_get(client, "ime") != NULL) {
        SCJbOpenObject(js, "keyboard_info");
        CopyString(js, "keyboard_layout", client, "keyboard_layout");
        CopyString(js, "keyboard_type", client, "keyboard_type");
        CopyInteger(js, "keyboard_subtype", client, "keyboard_subtype");
        CopyInteger(js, "function_keys", client, "function_keys");
        CopyString(js, "ime", client, "ime");
        SCJbClose(js);
    }
    CopyStringArray(js, "capabilities", json_object_get(client, "capabilities"));
}

static void AddRdpNegotiation(SCJsonBuilder *js, const Packet *p, uint64_t tx_id, const json_t *rdp)
{
    const json_t *flags = json_object_get(rdp, "flags");
    if (json_array_size(flags) > 0 && p->flow != NULL) {
        char uid[sizeof("18446744073709551615:18446744073709551615")];
        snprintf(uid, sizeof(uid), "%" PRIu64 ":%" PRIu64, FlowGetId(p->flow), tx_id);
        SCJbOpenObject(js, "request");
        SCJbSetString(js, "uid", uid);
        CopyStringArray(js, "flags", flags);
        SCJbClose(js);
    }

    const json_t *server_flags = json_object_get(rdp, "server_supports");
    const json_t *code = json_object_get(rdp, "error_code");
    if (json_is_integer(code) || json_array_size(server_flags) > 0) {
        SCJbOpenObject(js, "response");
        CopyInteger(js, "code", rdp, "error_code");
        CopyString(js, "error_message", rdp, "reason");
        CopyStringArray(js, "flags", server_flags);
        SCJbClose(js);
        if (json_is_integer(code)) {
            SCJbSetUint(js, "status_id", 2);
        }
    }
}

SCJsonBuilder *OCSFRdpBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    SCJsonBuilder *source = SCJbNewObject();
    if (source == NULL) {
        return NULL;
    }
    if (!SCRdpToJson(tx, source)) {
        SCJbFree(source);
        return NULL;
    }
    json_t *record = OCSFBuilderToJson(source);
    if (record == NULL) {
        return NULL;
    }
    const json_t *rdp = json_object_get(record, "rdp");
    const uint32_t activity_id =
            RdpActivityId(json_string_value(json_object_get(rdp, "event_type")));
    if (activity_id == 0) {
        json_decref(record);
        return NULL;
    }
    SCJsonBuilder *js = OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "rdp", OCSF_RDP_CLASS_ID, activity_id);
    if (js == NULL) {
        json_decref(record);
        return NULL;
    }

    AddRdpClient(js, json_object_get(rdp, "client"));
    CopyString(js, "identifier_cookie", rdp, "cookie");
    CopyStringArray(js, "certificate_chain", json_object_get(rdp, "x509_serials"));
    AddRdpNegotiation(js, p, tx_id, rdp);
    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    CopyString(js, "rdp_negotiated_protocol", rdp, "protocol");
    SCJbClose(js);
    json_decref(record);
    return FinishEvent(js);
}

static const json_t *Http2HeaderValue(const json_t *headers, const char *key)
{
    size_t index;
    json_t *header;
    json_array_foreach (headers, index, header) {
        const char *name = json_string_value(json_object_get(header, "name"));
        if (name != NULL && strcasecmp(name, key) == 0) {
            return json_object_get(header, "value");
        }
    }
    return NULL;
}

static void AddHttp2Authority(SCJsonBuilder *js, const json_t *authority)
{
    const char *host = json_string_value(authority);
    const size_t len = json_string_length(authority);
    if (len == 0 || len > UINT32_MAX) {
        return;
    }
    const char *end = host + len;
    const char *port = NULL;
    if (host[0] == '[') {
        const char *close = memchr(host, ']', len);
        if (close == NULL) {
            return;
        }
        if (close + 1 < end && close[1] == ':') {
            port = close + 1;
        }
    } else {
        port = memchr(host, ':', len);
    }
    const size_t host_len = port == NULL ? len : (size_t)(port - host);
    if (host_len == 0) {
        return;
    }
    SCJbSetStringFromBytes(js, "hostname", (const uint8_t *)host, (uint32_t)host_len);
    if (port == NULL || port + 1 == end || end - port > 6) {
        return;
    }
    unsigned int port_num = 0;
    for (port++; port < end; port++) {
        if (*port < '0' || *port > '9') {
            return;
        }
        port_num = port_num * 10 + (unsigned int)(*port - '0');
    }
    if (port_num <= UINT16_MAX) {
        SCJbSetUint(js, "port", port_num);
    }
}

static void AddHttp2Response(SCJsonBuilder *js, json_int_t status, const json_t *headers)
{
    SCJbOpenObject(js, "http_response");
    SCJbSetUint(js, "code", (uint64_t)status);
    const json_t *content_type = Http2HeaderValue(headers, "content-type");
    const char *value = json_string_value(content_type);
    if (value != NULL) {
        size_t len = json_string_length(content_type);
        const char *semicolon = memchr(value, ';', len);
        if (semicolon != NULL) {
            len = (size_t)(semicolon - value);
        }
        if (len > 0 && len <= UINT32_MAX) {
            SCJbSetStringFromBytes(js, "content_type", (const uint8_t *)value, (uint32_t)len);
        }
    }
    SCJbClose(js);
}

SCJsonBuilder *OCSFHttp2BuildEvent(
        const Packet *p, void *state, void *tx, uint64_t tx_id, bool request_required)
{
    SCJsonBuilder *source = SCJbNewObject();
    if (source == NULL) {
        return NULL;
    }
    if (!SCHttp2LogJson(tx, source)) {
        SCJbFree(source);
        return NULL;
    }
    json_t *record = OCSFBuilderToJson(source);
    if (record == NULL) {
        return NULL;
    }

    const json_t *http = json_object_get(record, "http");
    const json_t *request = json_object_get(http, "request_headers");
    const json_t *response = json_object_get(http, "response_headers");
    const json_t *method = Http2HeaderValue(request, ":method");
    const json_t *target = Http2HeaderValue(request, ":path");
    const json_t *authority = Http2HeaderValue(request, ":authority");
    if (authority == NULL) {
        authority = Http2HeaderValue(request, "host");
    }
    const bool has_request = json_string_length(method) > 0 || json_string_length(target) > 0 ||
                             json_string_length(authority) > 0;
    const json_int_t status = json_integer_value(json_object_get(http, "status"));
    const bool has_response = status >= 100 && status <= 999;
    if (!has_request && (request_required || !has_response)) {
        json_decref(record);
        return NULL;
    }

    const uint32_t activity_id =
            OCSFHttpActivityId((const uint8_t *)json_string_value(method), json_string_length(method));
    SCJsonBuilder *js =
            OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "http2", OCSF_HTTP_CLASS_ID, activity_id);
    if (js == NULL) {
        json_decref(record);
        return NULL;
    }
    if (activity_id == OCSF_HTTP_OTHER_ACTIVITY_ID) {
        SetString(js, "activity_name", method);
    }
    const char *path = json_string_value(target);
    const bool mapped_path = json_string_length(target) > 0 && path[0] == '/';
    if (has_request) {
        SCJbOpenObject(js, "http_request");
        OCSFHttpSetMethod(js, activity_id);
        SCJbSetString(js, "version", "2");
        SetString(js, "user_agent", Http2HeaderValue(request, "user-agent"));
        SetString(js, "referrer", Http2HeaderValue(request, "referer"));
        if (mapped_path) {
            SCJbOpenObject(js, "url");
            OCSFHttpSetPath(js, (const uint8_t *)path, json_string_length(target));
            AddHttp2Authority(js, authority);
            SetString(js, "scheme", Http2HeaderValue(request, ":scheme"));
            SCJbClose(js);
        }
        SCJbClose(js);
    }
    if (has_response) {
        AddHttp2Response(js, status, response);
    }

    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    CopyInteger(js, "http2_stream_id", json_object_get(http, "http2"), "stream_id");
    if (!mapped_path) {
        SetString(js, "http_request_target", json_string_length(target) > 0 ? target : authority);
    }
    if (!has_response) {
        SetString(js, "http_status_string", Http2HeaderValue(response, ":status"));
    }
    SCJbClose(js);
    json_decref(record);
    return FinishEvent(js);
}
