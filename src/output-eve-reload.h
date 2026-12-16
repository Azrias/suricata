/* Copyright (C) 2026 Open Information Security Foundation
 *
 * This program is free software under the GNU General Public License version 2.
 */

#ifndef SURICATA_OUTPUT_EVE_RELOAD_H
#define SURICATA_OUTPUT_EVE_RELOAD_H

#include "output.h"

bool EveReloadWrapModule(OutputModule *);
bool EveReloadStart(SCConfNode *);
const char *EveReloadApply(SCConfNode *root);
void EveReloadShutdown(void);
void EveReloadReadLock(void);
void EveReloadReadUnlock(void);

#endif
