/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include "t.h"
#include "../../src/titer.h"

int main(void)
{
    CHECK_STR(TITER_NAME, "titer");
    CHECK(strlen(TITER_VERSION) >= 5);
    return T_DONE();
}
