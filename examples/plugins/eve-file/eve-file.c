/* Copyright (C) 2026 Open Information Security Foundation
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "suricata-common.h"
#include "conf.h"
#include "output-eve.h"
#include "suricata-plugin.h"
#include "util-conf.h"
#include "util-debug.h"
#include "util-path.h"

#define FILETYPE_NAME "eve-file-plugin"
#define DEFAULT_FILENAME "eve-plugin.json"

static int EveFileInit(const SCConfNode *conf, const bool threaded, void **data)
{
    if (threaded) {
        SCLogError("%s requires threaded: false", FILETYPE_NAME);
        return -1;
    }

    const char *filename = SCConfNodeLookupChildValue(conf, "filename");
    if (filename == NULL)
        filename = DEFAULT_FILENAME;

    char path[PATH_MAX];
    if (!PathIsAbsolute(filename)) {
        int length = snprintf(path, sizeof(path), "%s/%s", SCConfigGetLogDirectory(), filename);
        if (length < 0 || (size_t)length >= sizeof(path)) {
            SCLogError("EVE plugin output path is too long: %s", filename);
            return -1;
        }
        filename = path;
    }

    FILE *file = fopen(filename, "ab");
    if (file == NULL) {
        SCLogError("Failed to open EVE plugin output %s: %s", filename, strerror(errno));
        return -1;
    }
    *data = file;
    return 0;
}

static void EveFileDeinit(void *data)
{
    if (fclose(data) != 0)
        SCLogError("Failed to close EVE plugin output: %s", strerror(errno));
}

static int EveFileWrite(
        const char *buffer, const int length, const void *data, void *thread_data)
{
    (void)thread_data;
    // One stdio call keeps the record and its newline together across EVE writers.
    if (fprintf((FILE *)data, "%.*s\n", length, buffer) < 0) {
        SCLogError("Failed to write EVE plugin output: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static void EveFileRegister(void)
{
    static SCEveFileType filetype = {
        .name = FILETYPE_NAME,
        .Init = EveFileInit,
        .Deinit = EveFileDeinit,
        .Write = EveFileWrite,
    };
    if (!SCRegisterEveFileType(&filetype))
        FatalError("Failed to register %s", FILETYPE_NAME);
}

#ifdef _WIN32
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
SCPlugin *SCPluginRegister(void)
{
    static SCPlugin plugin = {
        .version = SC_API_VERSION,
        .suricata_version = SC_PACKAGE_VERSION,
        .name = FILETYPE_NAME,
        .plugin_version = "1.0.0",
        .license = "GPL-2.0-only",
        .author = "Open Information Security Foundation",
        .Init = EveFileRegister,
    };
    return &plugin;
}
