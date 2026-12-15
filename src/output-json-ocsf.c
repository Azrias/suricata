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
 * version 2 along with this program; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

#include "suricata-common.h"
#include "output-json-ocsf.h"
#include "output-ocsf.h"

#define OCSF_UNKNOWN_ID 0

/* Array indices are the OCSF 1.10 HTTP Activity IDs. */
static const char *const http_methods[] = {
    [1] = "CONNECT",
    [2] = "DELETE",
    [3] = "GET",
    [4] = "HEAD",
    [5] = "OPTIONS",
    [6] = "POST",
    [7] = "PUT",
    [8] = "TRACE",
    [9] = "PATCH",
    [10] = "ACL",
    [11] = "BASELINE-CONTROL",
    [12] = "BIND",
    [13] = "CHECKIN",
    [14] = "CHECKOUT",
    [15] = "COPY",
    [16] = "LABEL",
    [17] = "LINK",
    [18] = "LOCK",
    [19] = "MERGE",
    [20] = "MKACTIVITY",
    [21] = "MKCALENDAR",
    [22] = "MKCOL",
    [23] = "MKREDIRECTREF",
    [24] = "MKWORKSPACE",
    [25] = "MOVE",
    [26] = "ORDERPATCH",
    [27] = "PRI",
    [28] = "PROPFIND",
    [29] = "PROPPATCH",
    [30] = "QUERY",
    [31] = "REBIND",
    [32] = "REPORT",
    [33] = "SEARCH",
    [34] = "UNBIND",
    [35] = "UNCHECKOUT",
    [36] = "UNLINK",
    [37] = "UNLOCK",
    [38] = "UPDATE",
    [39] = "UPDATEREDIRECTREF",
    [40] = "VERSION-CONTROL",
};

static bool HasBytes(const bstr *value)
{
    return value != NULL && bstr_len(value) != 0;
}

static void SetBytes(SCJsonBuilder *js, const char *key, const uint8_t *value, size_t len)
{
    if (len > 0 && len <= UINT32_MAX) {
        SCJbSetStringFromBytes(js, key, value, (uint32_t)len);
    }
}

static void SetBstr(SCJsonBuilder *js, const char *key, const bstr *value)
{
    if (HasBytes(value)) {
        SetBytes(js, key, bstr_ptr(value), bstr_len(value));
    }
}

uint32_t OCSFHttpActivityId(const uint8_t *method, size_t len)
{
    if (len == 0) {
        return OCSF_UNKNOWN_ID;
    }
    for (uint32_t id = 1; id < ARRAY_SIZE(http_methods); id++) {
        if (len == strlen(http_methods[id]) && memcmp(method, http_methods[id], len) == 0) {
            return id;
        }
    }
    return OCSF_HTTP_OTHER_ACTIVITY_ID;
}

void OCSFHttpSetMethod(SCJsonBuilder *js, uint32_t activity_id)
{
    if (activity_id > 0 && activity_id < ARRAY_SIZE(http_methods)) {
        SCJbSetString(js, "http_method", http_methods[activity_id]);
    }
}

/* Finds the authority of an absolute target and leaves the scheme available as a slice. */
static const uint8_t *HttpTargetAuthority(const uint8_t *target, size_t len)
{
    if (!isalpha(target[0])) {
        return NULL;
    }
    size_t scheme_len = 1;
    while (scheme_len < len && (isalnum(target[scheme_len]) || target[scheme_len] == '+' ||
                                       target[scheme_len] == '-' || target[scheme_len] == '.')) {
        scheme_len++;
    }
    if (len - scheme_len <= 3 || memcmp(target + scheme_len, "://", 3) != 0) {
        return NULL;
    }
    const uint8_t *authority = target + scheme_len + 3;
    if (*authority == '/' || *authority == '?' || *authority == '#') {
        return NULL;
    }
    return authority;
}

void OCSFHttpSetPath(SCJsonBuilder *js, const uint8_t *path, size_t len)
{
    const uint8_t *end = path + len;
    const uint8_t *fragment = memchr(path, '#', len);
    if (fragment != NULL) {
        end = fragment;
    }
    const uint8_t *query = memchr(path, '?', (size_t)(end - path));
    if (query != NULL) {
        SetBytes(js, "path", path, (size_t)(query - path));
        SetBytes(js, "query_string", query + 1, (size_t)(end - query - 1));
    } else {
        SetBytes(js, "path", path, (size_t)(end - path));
    }
}

static bool AddRequestUrl(SCJsonBuilder *js, htp_tx_t *tx, const bstr *value)
{
    if (!HasBytes(value) || bstr_len(value) > UINT32_MAX) {
        return false;
    }
    const uint8_t *target = bstr_ptr(value);
    const size_t len = bstr_len(value);
    const uint8_t *end = target + len;
    const uint8_t *authority = HttpTargetAuthority(target, len);
    if (authority == NULL && *target != '/') {
        return false;
    }

    SCJbOpenObject(js, "url");
    SetBstr(js, "hostname", htp_tx_request_hostname(tx));
    const int32_t port = htp_tx_request_port_number(tx);
    if (port >= 0 && port <= UINT16_MAX) {
        SCJbSetUint(js, "port", (uint16_t)port);
    }

    const uint8_t *path = target;
    if (authority != NULL) {
        SetBytes(js, "url_string", target, len);
        SetBytes(js, "scheme", target, (size_t)(authority - target - 3));
        path = authority;
        while (path < end && *path != '/' && *path != '?' && *path != '#') {
            path++;
        }
    }
    OCSFHttpSetPath(js, path, (size_t)(end - path));
    SCJbClose(js);
    return true;
}

static bool AddRequest(SCJsonBuilder *js, htp_tx_t *tx, const bstr *target, const bstr *protocol,
        uint32_t activity_id)
{
    SCJbOpenObject(js, "http_request");
    OCSFHttpSetMethod(js, activity_id);
    if (HasBytes(protocol)) {
        const size_t len = bstr_len(protocol);
        const uint8_t *bytes = bstr_ptr(protocol);
        if (len > 5 && memcmp(bytes, "HTTP/", 5) == 0) {
            SetBytes(js, "version", bytes + 5, len - 5);
        } else {
            SetBytes(js, "version", bytes, len);
        }
    } else if (htp_tx_is_protocol_0_9(tx)) {
        SCJbSetString(js, "version", "0.9");
    }
    const bool mapped_target = AddRequestUrl(js, tx, target);
    SetBstr(js, "user_agent", htp_header_value(htp_tx_request_header(tx, "user-agent")));
    SetBstr(js, "referrer", htp_header_value(htp_tx_request_header(tx, "referer")));
    SCJbClose(js);
    return mapped_target;
}

static void AddResponse(SCJsonBuilder *js, htp_tx_t *tx, uint32_t code)
{
    SCJbOpenObject(js, "http_response");
    SCJbSetUint(js, "code", code);
    SetBstr(js, "status", htp_tx_response_message(tx));
    const htp_header_t *content_type = htp_tx_response_header(tx, "content-type");
    if (content_type != NULL) {
        const uint8_t *value = htp_header_value_ptr(content_type);
        size_t len = htp_header_value_len(content_type);
        const uint8_t *parameters = memchr(value, ';', len);
        if (parameters != NULL) {
            len = (size_t)(parameters - value);
        }
        SetBytes(js, "content_type", value, len);
    }
    SCJbClose(js);
}

SCJsonBuilder *OCSFHttpBuildEvent(const Packet *p, htp_tx_t *tx, uint64_t tx_id, bool request_required)
{
    const bstr *method = htp_tx_request_method(tx);
    const bstr *target = htp_tx_request_uri(tx);
    const bstr *protocol = htp_tx_request_protocol(tx);
    const bool has_request = HasBytes(method) || HasBytes(target) || HasBytes(protocol);
    const int32_t code = htp_tx_response_status_number(tx);
    if (!has_request && (request_required || code <= 0)) {
        return NULL;
    }

    const uint32_t activity_id =
            method != NULL ? OCSFHttpActivityId(bstr_ptr(method), bstr_len(method)) : 0;
    SCJsonBuilder *js =
            OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "http", OCSF_HTTP_CLASS_ID, activity_id);
    if (unlikely(js == NULL)) {
        return NULL;
    }
    if (activity_id == OCSF_HTTP_OTHER_ACTIVITY_ID) {
        SetBstr(js, "activity_name", method);
    }
    const bool mapped_target = has_request && AddRequest(js, tx, target, protocol, activity_id);
    if (code > 0) {
        AddResponse(js, tx, (uint32_t)code);
    }

    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    if (!mapped_target) {
        SetBstr(js, "http_request_target", target);
    }
    if (code <= 0) {
        SetBstr(js, "http_status_string", htp_tx_response_status(tx));
    }
    SCJbClose(js);

    if (!SCJbClose(js)) {
        SCJbFree(js);
        return NULL;
    }
    return js;
}
