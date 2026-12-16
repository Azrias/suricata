/* Copyright (C) 2026 Open Information Security Foundation
 *
 * This program is free software under the GNU General Public License version 2.
 */

#include "suricata-common.h"
#include "conf.h"
#include "output-eve-reload.h"
#include "output-json.h"
#include "util-file.h"
#include "util-logopenfile.h"

typedef struct EveOutput_ {
    const OutputModule *module;
    OutputCtx *ctx;
    TAILQ_ENTRY(EveOutput_) next;
} EveOutput;

typedef struct EveGeneration_ {
    SCConfNode *root;
    TAILQ_HEAD(, EveOutput_) outputs;
} EveGeneration;

typedef struct EveThreadOutput_ {
    void *data;
    TAILQ_ENTRY(EveThreadOutput_) next;
} EveThreadOutput;

typedef TAILQ_HEAD(, EveThreadOutput_) EveThreadOutputs;

typedef struct EveDispatch_ {
    const OutputModule *module;
    ThreadVars *tv;
    int64_t system_thread_id;
    EveThreadOutputs active;
    EveThreadOutputs staged;
    TAILQ_ENTRY(EveDispatch_) next;
} EveDispatch;

static SCRWLock eve_lock = PTHREAD_RWLOCK_INITIALIZER;
static TAILQ_HEAD(, EveDispatch_) dispatches = TAILQ_HEAD_INITIALIZER(dispatches);
static EveGeneration *generation;
/* Set before thread creation and cleared after all logging threads exit. */
static bool reload_running;
static bool startup_forced_files;

void EveReloadReadLock(void)
{
    if (reload_running)
        SCRWLockRDLock(&eve_lock);
}

void EveReloadReadUnlock(void)
{
    if (reload_running)
        SCRWLockUnlock(&eve_lock);
}

static void EveGenerationFree(EveGeneration *old)
{
    if (old == NULL)
        return;

    EveOutput *output;
    while ((output = TAILQ_FIRST(&old->outputs)) != NULL) {
        TAILQ_REMOVE(&old->outputs, output, next);
        output->ctx->DeInit(output->ctx);
        SCFree(output);
    }
    if (old->root != NULL)
        SCConfNodeFree(old->root);
    SCFree(old);
}

static bool EveGenerationAdd(EveGeneration *next, const OutputModule *module, OutputCtx *ctx)
{
    EveOutput *output = SCCalloc(1, sizeof(*output));
    if (output == NULL)
        return false;
    output->module = module;
    output->ctx = ctx;
    TAILQ_INSERT_TAIL(&next->outputs, output, next);
    return true;
}

static bool EveReloadableDestination(const OutputJsonCtx *ctx)
{
    return ctx->json_out != LOGFILE_TYPE_FILETYPE ||
            strcmp(ctx->filetype->name, "nullsink") == 0;
}

static bool EveRegisterInstance(EveGeneration *next, SCConfNode *conf, bool runtime)
{
    if (runtime) {
        const char *type = SCConfNodeLookupChildValue(conf, "filetype");
        if (type == NULL)
            type = SCConfNodeLookupChildValue(conf, "type");
        const char *append = SCConfNodeLookupChildValue(conf, "append");
        const bool regular = type == NULL || strcmp(type, "regular") == 0 ||
                strcmp(type, "file") == 0;
        const bool supported = regular || strcmp(type, "unix_stream") == 0 ||
                strcmp(type, "unix_dgram") == 0 || strcmp(type, "redis") == 0 ||
                strcmp(type, "nullsink") == 0;
        if (!supported || (regular && append != NULL && !SCConfValIsTrue(append))) {
            SCLogError("Unsupported EVE reload destination or non-append file mode");
            return false;
        }
    }

    EveOutput *parent_entry = SCCalloc(1, sizeof(*parent_entry));
    if (parent_entry == NULL)
        return false;
    OutputInitResult parent = OutputJsonInitCtx(conf);
    if (!parent.ok || parent.ctx == NULL) {
        SCFree(parent_entry);
        return false;
    }
    OutputJsonCtx *ctx = parent.ctx->data;
    if (runtime && !LogFileReloadReady(ctx->file_ctx)) {
        parent.ctx->DeInit(parent.ctx);
        SCFree(parent_entry);
        return false;
    }
    ctx->reload_managed = true;

    bool ok = true;
    SCConfNode *types = SCConfNodeLookupChild(conf, "types");
    if (types != NULL && !SCConfNodeIsSequence(types))
        ok = false;
    for (SCConfNode *type = ok && types != NULL ? TAILQ_FIRST(&types->head) : NULL;
            type != NULL; type = TAILQ_NEXT(type, next)) {
        if (type->val == NULL) {
            ok = false;
            break;
        }
        SCConfNode *settings = SCConfNodeLookupChild(type, type->val);
        const char *enabled =
                settings == NULL ? NULL : SCConfNodeLookupChildValue(settings, "enabled");
        if (enabled != NULL && !SCConfValIsTrue(enabled)) {
            if (!SCConfValIsFalse(enabled))
                ok = false;
            continue;
        }
        const char *name = strcmp(type->val, "ikev2") == 0 ? "ike" : type->val;
        char module_name[256];
        if (snprintf(module_name, sizeof(module_name), "eve-log.%s", name) >=
                (int)sizeof(module_name)) {
            ok = false;
            break;
        }
        if (strcmp(name, "files") == 0 && settings != NULL &&
                (SCConfNodeChildValueIsTrue(settings, "force-filestore") ||
                        SCConfNodeChildValueIsTrue(settings, "force-magic") ||
                        SCConfNodeLookupChild(settings, "force-hash") != NULL)) {
            if (runtime) {
                SCLogError("EVE reload cannot replace process-wide forced file extraction settings");
                ok = false;
                break;
            }
            startup_forced_files = true;
        }

        bool found = false;
        OutputModule *module;
        TAILQ_FOREACH (module, &output_modules, entries) {
            if (module->parent_name == NULL || strcmp(module->parent_name, "eve-log") != 0 ||
                    strcmp(module->conf_name, module_name) != 0)
                continue;
            found = true;
            OutputModule wrapped = *module;
            if (module->InitSubFunc == NULL || !EveReloadWrapModule(&wrapped)) {
                ok = false;
                break;
            }
            if (strcmp(name, "drop") == 0 || strcmp(name, "anomaly") == 0) {
                EveOutput *existing;
                TAILQ_FOREACH (existing, &next->outputs, next) {
                    if (existing->module == module) {
                        SCLogError("only one '%s' logger can be enabled", name);
                        ok = false;
                        break;
                    }
                }
                if (!ok)
                    break;
            }
            OutputInitResult sub = module->InitSubFunc(settings, parent.ctx);
            if (!sub.ok || sub.ctx == NULL) {
                ok = false;
                break;
            }
            if (!EveGenerationAdd(next, module, sub.ctx)) {
                sub.ctx->DeInit(sub.ctx);
                ok = false;
                break;
            }
        }
        if (!found || !ok) {
            SCLogError("Unable to configure EVE event type %s", name);
            ok = false;
            break;
        }
    }
    /* Put the parent after every child, including on partial construction. */
    parent_entry->ctx = parent.ctx;
    TAILQ_INSERT_TAIL(&next->outputs, parent_entry, next);
    return ok;
}

static EveGeneration *EveGenerationNew(SCConfNode *outputs, bool runtime)
{
    if (outputs != NULL && !SCConfNodeIsSequence(outputs))
        return NULL;
    EveGeneration *next = SCCalloc(1, sizeof(*next));
    if (next == NULL)
        return NULL;
    TAILQ_INIT(&next->outputs);
    if (outputs == NULL)
        return next;

    SCConfNode *item;
    TAILQ_FOREACH (item, &outputs->head, next) {
        if (item->val == NULL || strcmp(item->val, "eve-log") != 0)
            continue;
        SCConfNode *conf = SCConfNodeLookupChild(item, "eve-log");
        const char *enabled = conf == NULL ? NULL : SCConfNodeLookupChildValue(conf, "enabled");
        if (conf == NULL || (enabled != NULL && !SCConfValIsTrue(enabled) &&
                                    !SCConfValIsFalse(enabled)) ||
                (enabled != NULL && SCConfValIsTrue(enabled) &&
                        !EveRegisterInstance(next, conf, runtime))) {
            EveGenerationFree(next);
            return NULL;
        }
    }
    return next;
}

static void EveThreadOutputsFree(EveDispatch *dispatch, EveThreadOutputs *outputs)
{
    EveThreadOutput *entry;
    while ((entry = TAILQ_FIRST(outputs)) != NULL) {
        TAILQ_REMOVE(outputs, entry, next);
        if (dispatch->module->ThreadDeinit != NULL)
            dispatch->module->ThreadDeinit(dispatch->tv, entry->data);
        SCFree(entry);
    }
}

static bool EveThreadOutputsInit(
        EveDispatch *dispatch, EveThreadOutputs *outputs, const EveGeneration *next)
{
    EveOutput *output;
    TAILQ_FOREACH (output, &next->outputs, next) {
        if (output->module != dispatch->module)
            continue;
        EveThreadOutput *entry = SCCalloc(1, sizeof(*entry));
        if (entry == NULL)
            return false;
        const bool ok = dispatch->module->ThreadInit == NULL ||
                dispatch->module->ThreadInit(dispatch->tv, output->ctx, &entry->data) == TM_ECODE_OK;
        if (!ok) {
            SCFree(entry);
            return false;
        }
        TAILQ_INSERT_TAIL(outputs, entry, next);
    }
    return true;
}

static TmEcode EveDispatchInit(ThreadVars *tv, const void *module, void **data)
{
    EveDispatch *dispatch = SCCalloc(1, sizeof(*dispatch));
    if (dispatch == NULL)
        return TM_ECODE_FAILED;
    dispatch->tv = tv;
    dispatch->module = module;
    dispatch->system_thread_id = SCGetThreadIdLong();
    TAILQ_INIT(&dispatch->active);
    TAILQ_INIT(&dispatch->staged);
    SCRWLockWRLock(&eve_lock);
    const bool ok = EveThreadOutputsInit(dispatch, &dispatch->active, generation);
    if (ok)
        TAILQ_INSERT_TAIL(&dispatches, dispatch, next);
    SCRWLockUnlock(&eve_lock);
    if (!ok) {
        EveThreadOutputsFree(dispatch, &dispatch->active);
        SCFree(dispatch);
        return TM_ECODE_FAILED;
    }
    *data = dispatch;
    return TM_ECODE_OK;
}

static TmEcode EveDispatchDeinit(ThreadVars *tv, void *data)
{
    EveDispatch *dispatch = data;
    SCRWLockWRLock(&eve_lock);
    TAILQ_REMOVE(&dispatches, dispatch, next);
    EveThreadOutputsFree(dispatch, &dispatch->active);
    SCRWLockUnlock(&eve_lock);
    SCFree(dispatch);
    return TM_ECODE_OK;
}

static bool EvePacketCondition(ThreadVars *tv, void *data, const Packet *p)
{
    EveDispatch *dispatch = data;
    return !TAILQ_EMPTY(&dispatch->active);
}

static int EvePacketLog(ThreadVars *tv, void *data, const Packet *p)
{
    EveDispatch *dispatch = data;
    EveThreadOutput *entry;
    TAILQ_FOREACH (entry, &dispatch->active, next) {
        if (dispatch->module->PacketConditionFunc(tv, entry->data, p))
            dispatch->module->PacketLogFunc(tv, entry->data, p);
    }
    return 0;
}

static int EveTxLog(
        ThreadVars *tv, void *data, const Packet *p, Flow *f, void *state, void *tx, uint64_t tx_id)
{
    EveDispatch *dispatch = data;
    EveThreadOutput *entry;
    TAILQ_FOREACH (entry, &dispatch->active, next)
        dispatch->module->TxLogFunc(tv, entry->data, p, f, state, tx, tx_id);
    return 0;
}

static int EveFlowLog(ThreadVars *tv, void *data, Flow *f)
{
    EveDispatch *dispatch = data;
    EveReloadReadLock();
    EveThreadOutput *entry;
    TAILQ_FOREACH (entry, &dispatch->active, next)
        dispatch->module->FlowLogFunc(tv, entry->data, f);
    EveReloadReadUnlock();
    return 0;
}

static int EveStatsLog(ThreadVars *tv, void *data, const StatsTable *stats)
{
    EveDispatch *dispatch = data;
    EveReloadReadLock();
    EveThreadOutput *entry;
    TAILQ_FOREACH (entry, &dispatch->active, next)
        dispatch->module->StatsLogFunc(tv, entry->data, stats);
    EveReloadReadUnlock();
    return 0;
}

static int EveFileLog(ThreadVars *tv, void *data, const Packet *p, const File *file, void *tx,
        const uint64_t tx_id, uint8_t direction)
{
    EveDispatch *dispatch = data;
    EveThreadOutput *entry;
    TAILQ_FOREACH (entry, &dispatch->active, next)
        dispatch->module->FileLogFunc(tv, entry->data, p, file, tx, tx_id, direction);
    return 0;
}

bool EveReloadWrapModule(OutputModule *module)
{
    module->ThreadInit = EveDispatchInit;
    module->ThreadDeinit = EveDispatchDeinit;
    if (module->PacketLogFunc != NULL) {
        module->PacketConditionFunc = EvePacketCondition;
        module->PacketLogFunc = EvePacketLog;
    } else if (module->TxLogFunc != NULL) {
        module->TxLogFunc = EveTxLog;
    } else if (module->FlowLogFunc != NULL) {
        module->FlowLogFunc = EveFlowLog;
    } else if (module->StatsLogFunc != NULL) {
        module->StatsLogFunc = EveStatsLog;
    } else if (module->FileLogFunc != NULL) {
        module->FileLogFunc = EveFileLog;
    } else {
        return false;
    }
    return true;
}

bool EveReloadStart(SCConfNode *outputs)
{
    FileForceTrackingEnable();
    generation = EveGenerationNew(outputs, false);
    if (generation == NULL)
        return false;
    reload_running = true;
    return true;
}

const char *EveReloadApply(SCConfNode *root)
{
    if (!reload_running)
        return "EVE reload is unavailable in this run mode";
    if (startup_forced_files)
        return "reload requires a restart when EVE sets forced file extraction";

    EveOutput *active;
    TAILQ_FOREACH (active, &generation->outputs, next) {
        if (active->module == NULL && !EveReloadableDestination(active->ctx->data))
            return "an active EVE filetype requires a restart";
    }

    EveGeneration *next = EveGenerationNew(SCConfNodeLookupChild(root, "outputs"), true);
    if (next == NULL)
        return "cannot construct replacement EVE configuration";

    const char *error = NULL;
    SCRWLockWRLock(&eve_lock);
    EveDispatch *dispatch;
    TAILQ_FOREACH (dispatch, &dispatches, next) {
        LogFileSetInitThread(dispatch->system_thread_id);
        const bool ok = EveThreadOutputsInit(dispatch, &dispatch->staged, next);
        LogFileSetInitThread(0);
        if (!ok) {
            error = "cannot initialize replacement EVE logger thread";
            break;
        }
    }

    if (error == NULL) {
        EveOutput *output;
        TAILQ_FOREACH (output, &generation->outputs, next) {
            if (output->module == NULL &&
                    !OutputJsonFlushGeneration(output->ctx->data)) {
                error = "cannot flush previous EVE destination";
                break;
            }
        }
    }

    if (error == NULL) {
        TAILQ_FOREACH (dispatch, &dispatches, next) {
            EveThreadOutputsFree(dispatch, &dispatch->active);
            TAILQ_CONCAT(&dispatch->active, &dispatch->staged, next);
        }
        EveGenerationFree(generation);
        next->root = root;
        generation = next;
    } else {
        TAILQ_FOREACH (dispatch, &dispatches, next)
            EveThreadOutputsFree(dispatch, &dispatch->staged);
        EveGenerationFree(next);
    }
    SCRWLockUnlock(&eve_lock);
    return error;
}

void EveReloadShutdown(void)
{
    EveGenerationFree(generation);
    generation = NULL;
    reload_running = false;
    startup_forced_files = false;
}
