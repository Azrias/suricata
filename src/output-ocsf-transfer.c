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
#include "app-layer-ftp.h"
#include "app-layer-smtp.h"
#include "output-ocsf.h"
#include "output-ocsf-transfer.h"

#define OCSF_SMB_CLASS_ID   4006
#define OCSF_FTP_CLASS_ID   4008
#define OCSF_EMAIL_CLASS_ID 4009

typedef struct TextSlice_ {
    const uint8_t *data;
    uint32_t len;
} TextSlice;

static SCJsonBuilder *FinishEvent(SCJsonBuilder *js)
{
    if (SCJbClose(js)) {
        return js;
    }
    SCJbFree(js);
    return NULL;
}

static const char *FieldString(const json_t *fields, const char *key)
{
    const char *value = json_string_value(json_object_get(fields, key));
    return value != NULL && *value != '\0' ? value : NULL;
}

static void CopyString(
        SCJsonBuilder *js, const char *target, const json_t *fields, const char *source)
{
    const char *value = FieldString(fields, source);
    if (value != NULL) {
        SCJbSetString(js, target, value);
    }
}

static bool CopyStringArray(
        SCJsonBuilder *js, const char *target, const json_t *array)
{
    size_t index;
    json_t *entry;
    bool written = false;
    json_array_foreach (array, index, entry) {
        const char *value = json_string_value(entry);
        if (value == NULL || *value == '\0') {
            continue;
        }
        if (!written) {
            SCJbOpenArray(js, target);
            written = true;
        }
        SCJbAppendString(js, value);
    }
    if (written) {
        SCJbClose(js);
    }
    return written;
}

/* The EVE envelope can keep angle brackets and a MIME header can include a
 * display name. Extract the address without passing those through as email_t. */
static TextSlice EmailAddress(const uint8_t *data, uint32_t len)
{
    if (data == NULL || len == 0) {
        return (TextSlice){ 0 };
    }
    const uint8_t *end = data + len;
    const uint8_t *open = memchr(data, '<', len);
    if (open != NULL) {
        data = open + 1;
        end = memchr(data, '>', (size_t)(end - data));
        if (end == NULL) {
            return (TextSlice){ 0 };
        }
    }
    while (data < end && isspace(*data)) {
        data++;
    }
    while (end > data && isspace(end[-1])) {
        end--;
    }
    const uint8_t *at = memchr(data, '@', (size_t)(end - data));
    if (at == NULL || at == data || at + 1 == end) {
        return (TextSlice){ 0 };
    }
    for (const uint8_t *c = data; c < end; c++) {
        if (*c <= ' ' || *c == '<' || *c == '>' || (*c == '@' && c != at)) {
            return (TextSlice){ 0 };
        }
    }
    return (TextSlice){ data, (uint32_t)(end - data) };
}

static TextSlice EmailFieldAddress(const json_t *field)
{
    const size_t len = json_string_length(field);
    if (len > UINT32_MAX) {
        return (TextSlice){ 0 };
    }
    return EmailAddress((const uint8_t *)json_string_value(field), (uint32_t)len);
}

static bool AddRecipient(SCJsonBuilder *js, const char *key, TextSlice address, bool *written)
{
    if (address.len == 0) {
        return false;
    }
    if (!*written) {
        SCJbOpenArray(js, key);
        *written = true;
    }
    SCJbAppendStringFromBytes(js, address.data, address.len);
    return true;
}

static bool AddEnvelopeRecipients(
        SCJsonBuilder *js, const char *key, const SMTPTransaction *tx)
{
    bool written = false;
    const SMTPString *recipient;
    TAILQ_FOREACH (recipient, &tx->rcpt_to_list, next) {
        AddRecipient(js, key, EmailAddress(recipient->str, recipient->len), &written);
    }
    if (written) {
        SCJbClose(js);
    }
    return written;
}

static bool AddHeaderRecipients(SCJsonBuilder *js, const char *key, const json_t *fields)
{
    bool written = false;
    size_t index;
    json_t *entry;
    json_array_foreach (json_object_get(fields, key), index, entry) {
        AddRecipient(js, key, EmailFieldAddress(entry), &written);
    }
    if (written) {
        SCJbClose(js);
    }
    return written;
}

static json_t *SmtpMessageFields(const SMTPTransaction *tx)
{
    if (tx->mime_state == NULL) {
        return NULL;
    }
    SCJsonBuilder *fields = SCJbNewObject();
    if (fields == NULL) {
        return NULL;
    }
    if (!SCMimeSmtpLogData(fields, tx->mime_state) ||
            !SCMimeSmtpLogFieldString(fields, tx->mime_state, "subject", "subject") ||
            !SCMimeSmtpLogFieldString(fields, tx->mime_state, "message-id", "message_uid")) {
        SCJbFree(fields);
        return NULL;
    }
    return OCSFBuilderToJson(fields);
}

static void AddSmtpAttachments(SCJsonBuilder *js, const json_t *fields)
{
    const json_t *attachments = json_object_get(fields, "attachment");
    if (json_array_size(attachments) != 0) {
        SCJbOpenArray(js, "files");
        size_t index;
        json_t *entry;
        json_array_foreach (attachments, index, entry) {
            const char *name = json_string_value(entry);
            if (name != NULL && *name != '\0') {
                SCJbStartObject(js);
                SCJbSetString(js, "name", name);
                SCJbSetUint(js, "type_id", 1);
                SCJbClose(js);
            }
        }
        SCJbClose(js);
    }

    const json_t *urls = json_object_get(fields, "url");
    if (json_array_size(urls) != 0) {
        SCJbOpenArray(js, "urls");
        size_t index;
        json_t *entry;
        json_array_foreach (urls, index, entry) {
            const char *url = json_string_value(entry);
            if (url != NULL && *url != '\0') {
                SCJbStartObject(js);
                SCJbSetString(js, "url_string", url);
                SCJbClose(js);
            }
        }
        SCJbClose(js);
    }
}

SCJsonBuilder *OCSFSmtpBuildEvent(const Packet *p, void *state, void *vtx, uint64_t tx_id)
{
    const SMTPState *smtp = state;
    const SMTPTransaction *tx = vtx;
    json_t *fields = SmtpMessageFields(tx);
    const TextSlice envelope_from = EmailAddress(tx->mail_from, tx->mail_from_len);
    const TextSlice header_from = EmailFieldAddress(json_object_get(fields, "from"));
    SCJsonBuilder *js = OCSFBuildEvent(p, OCSF_EMAIL_CLASS_ID, tx->is_data ? 1 : 0);
    if (js == NULL) {
        json_decref(fields);
        return NULL;
    }
    OCSFAddEndpoints(js, p, LOG_DIR_FLOW);
    SCJbSetString(js, "protocol_name", "smtp");
    SCJbSetUint(js, "direction_id", 0);
    if (tx->is_data) {
        SCJbSetString(js, "command", "DATA");
    }
    if (envelope_from.len > 0) {
        SCJbSetStringFromBytes(js, "from", envelope_from.data, envelope_from.len);
    }
    AddEnvelopeRecipients(js, "to", tx);

    SCJbOpenObject(js, "email");
    const TextSlice from = header_from.len > 0 ? header_from : envelope_from;
    if (from.len > 0) {
        SCJbSetStringFromBytes(js, "from", from.data, from.len);
    }
    bool has_to = AddHeaderRecipients(js, "to", fields);
    if (!has_to) {
        has_to = AddEnvelopeRecipients(js, "to", tx);
    }
    /* Email requires at least one sender or recipient. */
    if (from.len == 0 && !has_to) {
        json_decref(fields);
        SCJbFree(js);
        return NULL;
    }
    AddHeaderRecipients(js, "cc", fields);
    CopyString(js, "message_uid", fields, "message_uid");
    CopyString(js, "subject", fields, "subject");
    AddSmtpAttachments(js, fields);
    SCJbClose(js);
    json_decref(fields);

    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    if (smtp != NULL && smtp->helo != NULL && smtp->helo_len > 0) {
        SCJbSetStringFromBytes(js, "smtp_helo", smtp->helo, smtp->helo_len);
    }
    SCJbClose(js);
    return FinishEvent(js);
}

static uint32_t FtpActivityId(FtpRequestCommand command)
{
    switch (command) {
        case FTP_COMMAND_STOR:
        case FTP_COMMAND_STOU:
        case FTP_COMMAND_APPE:
            return 1;
        case FTP_COMMAND_RETR:
            return 2;
        case FTP_COMMAND_MDTM:
        case FTP_COMMAND_SIZE:
            return 3;
        case FTP_COMMAND_DELE:
            return 4;
        case FTP_COMMAND_RNFR:
        case FTP_COMMAND_RNTO:
            return 5;
        case FTP_COMMAND_LIST:
        case FTP_COMMAND_NLST:
        case FTP_COMMAND_MLSD:
            return 6;
        default:
            return 0;
    }
}

static void AddFtpCodes(SCJsonBuilder *js, const FTPTransaction *tx)
{
    bool open = false;
    const FTPResponseWrapper *entry;
    TAILQ_FOREACH (entry, &tx->response_list, next) {
        const FTPResponseLine *response = entry->response;
        if (response == NULL || response->code_length != 3 ||
                !isdigit((unsigned char)response->code[0]) ||
                !isdigit((unsigned char)response->code[1]) ||
                !isdigit((unsigned char)response->code[2])) {
            continue;
        }
        if (!open) {
            SCJbOpenArray(js, "codes");
            open = true;
        }
        SCJbAppendUint(js, (uint64_t)((response->code[0] - '0') * 100 +
                                            (response->code[1] - '0') * 10 +
                                            (response->code[2] - '0')));
    }
    if (open) {
        SCJbClose(js);
    }
}

static void AddFtpResponses(SCJsonBuilder *js, const FTPTransaction *tx)
{
    bool open = false;
    const FTPResponseWrapper *entry;
    TAILQ_FOREACH (entry, &tx->response_list, next) {
        const FTPResponseLine *response = entry->response;
        if (response == NULL || response->length == 0) {
            continue;
        }
        if (!open) {
            SCJbOpenArray(js, "command_responses");
            open = true;
        }
        SCJbAppendStringFromBytes(
                js, (const uint8_t *)response->response, (uint32_t)response->length);
    }
    if (open) {
        SCJbClose(js);
    }
}

SCJsonBuilder *OCSFFtpBuildEvent(const Packet *p, void *state, void *vtx, uint64_t tx_id)
{
    const FTPTransaction *tx = vtx;
    const FtpRequestCommand command = tx->command_descriptor.command_code;
    const char *name = NULL;
    uint8_t name_len = 0;
    if (command != FTP_COMMAND_UNKNOWN) {
        SCGetFtpCommandInfo(tx->command_descriptor.command_index, &name, NULL, &name_len);
    }
    uint32_t activity_id = FtpActivityId(command);
    if (activity_id == 0 && name != NULL) {
        activity_id = 99;
    }
    SCJsonBuilder *js = OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "ftp", OCSF_FTP_CLASS_ID, activity_id);
    if (js == NULL) {
        return NULL;
    }
    if (name != NULL) {
        SCJbSetString(js, "command", name);
    }
    if (activity_id == 99) {
        SCJbSetString(js, "activity_name", name);
    }
    /* A recognized file operation can carry a path. Other command parameters
     * can contain credentials and are intentionally excluded. */
    const uint32_t offset = (uint32_t)name_len + 1;
    if (activity_id >= 1 && activity_id <= 6 && tx->request != NULL &&
            tx->request_length > offset + 1) {
        SCJbSetStringFromBytes(js, "name", tx->request + offset, tx->request_length - offset - 1);
    }
    if (tx->dyn_port > 0) {
        SCJbSetUint(js, "port", tx->dyn_port);
    }
    if (command == FTP_COMMAND_PORT || command == FTP_COMMAND_EPRT ||
            command == FTP_COMMAND_PASV || command == FTP_COMMAND_EPSV) {
        SCJbSetString(js, "type", tx->active ? "active" : "passive");
    }
    AddFtpCodes(js, tx);
    if (command != FTP_COMMAND_PASS && command != FTP_COMMAND_ACCT &&
            command != FTP_COMMAND_USER) {
        AddFtpResponses(js, tx);
    }
    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    SCJbClose(js);
    return FinishEvent(js);
}

SCJsonBuilder *OCSFFtpDataBuildEvent(const Packet *p, void *state, void *vtx, uint64_t tx_id)
{
    const FtpDataState *tx = vtx;
    const uint32_t activity_id = FtpActivityId(tx->command);
    if (activity_id == 0) {
        return NULL;
    }
    SCJsonBuilder *fields = SCJbNewObject();
    if (fields == NULL) {
        return NULL;
    }
    EveFTPDataAddMetadata(tx, fields);
    json_t *root = OCSFBuilderToJson(fields);
    const json_t *data = json_object_get(root, "ftp_data");
    SCJsonBuilder *js = OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "ftp", OCSF_FTP_CLASS_ID, activity_id);
    if (js != NULL) {
        CopyString(js, "command", data, "command");
        CopyString(js, "name", data, "filename");
        SCJbOpenObject(js, "unmapped");
        SCJbSetUint(js, "tx_id", tx_id);
        SCJbSetBool(js, "ftp_data", true);
        SCJbClose(js);
    }
    json_decref(root);
    return js != NULL ? FinishEvent(js) : NULL;
}

static uint32_t SmbActivityId(const char *disposition, const char *command)
{
    static const char *const names[] = {
        "FILE_SUPERSEDE", "FILE_OPEN", "FILE_CREATE", "FILE_OPEN_IF", "FILE_OVERWRITE",
        "FILE_OVERWRITE_IF",
    };
    if (disposition != NULL) {
        for (uint32_t i = 0; i < ARRAY_SIZE(names); i++) {
            if (strcmp(disposition, names[i]) == 0) {
                return i + 1;
            }
        }
    }
    return command != NULL ? 99 : 0;
}

static void AddSmbFile(SCJsonBuilder *js, const json_t *fields)
{
    const char *path = FieldString(fields, "filename");
    const bool directory = path == NULL;
    if (directory) {
        path = FieldString(fields, "directory");
    }
    if (path == NULL) {
        path = FieldString(json_object_get(fields, "rename"), "to");
    }
    if (path == NULL || strcmp(path, "<share_root>") == 0) {
        return;
    }
    const char *name = path;
    for (const char *c = path; *c != '\0'; c++) {
        if ((*c == '/' || *c == '\\') && c[1] != '\0') {
            name = c + 1;
        }
    }
    SCJbOpenObject(js, "file");
    SCJbSetString(js, "name", name);
    SCJbSetString(js, "path", path);
    SCJbSetUint(js, "type_id", directory && FieldString(fields, "directory") ? 2 : 1);
    const json_int_t size = json_integer_value(json_object_get(fields, "size"));
    if (size > 0) {
        SCJbSetUint(js, "size", (uint64_t)size);
    }
    CopyString(js, "uid", fields, "fuid");
    SCJbClose(js);
}

static void AddSmbShare(SCJsonBuilder *js, const json_t *fields)
{
    const char *pipe_name = FieldString(fields, "named_pipe");
    if (pipe_name != NULL) {
        SCJbSetString(js, "share", pipe_name);
    } else {
        CopyString(js, "share", fields, "share");
    }
    const char *type = FieldString(fields, "share_type");
    if (type == NULL && pipe_name == NULL) {
        return;
    }
    const char *const types[] = { "UNKNOWN", "FILE", "PIPE", "PRINT" };
    if (type == NULL) {
        SCJbSetUint(js, "share_type_id", 2);
        return;
    }
    for (uint32_t i = 0; i < ARRAY_SIZE(types); i++) {
        if (strcmp(type, types[i]) == 0) {
            SCJbSetUint(js, "share_type_id", i);
            return;
        }
    }
}

SCJsonBuilder *OCSFSmbBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    SCJsonBuilder *input = SCJbNewObject();
    if (input == NULL) {
        return NULL;
    }
    if (!SCSmbLogJsonResponse(input, state, tx, 0)) {
        SCJbFree(input);
        return NULL;
    }
    json_t *fields = OCSFBuilderToJson(input);
    if (fields == NULL) {
        return NULL;
    }
    const char *command = FieldString(fields, "command");
    const uint32_t activity_id = SmbActivityId(FieldString(fields, "disposition"), command);
    SCJsonBuilder *js = OCSFBuildNetworkEvent(p, LOG_DIR_FLOW, "smb", OCSF_SMB_CLASS_ID, activity_id);
    if (js == NULL) {
        json_decref(fields);
        return NULL;
    }
    if (command != NULL) {
        SCJbSetString(js, "command", command);
    }
    if (activity_id == 99) {
        SCJbSetString(js, "activity_name", command);
    }
    CopyString(js, "dialect", fields, "dialect");
    CopyString(js, "open_type", fields, "access");
    CopyString(js, "status_code", fields, "status_code");
    CopyStringArray(js, "client_dialects", json_object_get(fields, "client_dialects"));
    const char *status = FieldString(fields, "status");
    if (status != NULL) {
        SCJbOpenObject(js, "response");
        SCJbSetString(js, "message", status);
        SCJbClose(js);
    }
    const json_t *tree_id = json_object_get(fields, "tree_id");
    if (json_is_integer(tree_id) && json_integer_value(tree_id) > 0) {
        char uid[32];
        snprintf(uid, sizeof(uid), "%" PRIu64, (uint64_t)json_integer_value(tree_id));
        SCJbSetString(js, "tree_uid", uid);
    }
    AddSmbFile(js, fields);
    AddSmbShare(js, fields);
    json_decref(fields);

    SCJbOpenObject(js, "unmapped");
    SCJbSetUint(js, "tx_id", tx_id);
    SCJbClose(js);
    return FinishEvent(js);
}
