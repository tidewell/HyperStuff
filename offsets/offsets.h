/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Firmware offset dispatcher.
 * Adding a new firmware: create offsets/XX_YY.h and add a case here.
 *
 * Only FW 11.40 is verified on real hardware.
 * All other firmware offsets are converted from public sources and UNVERIFIED.
 */
#pragma once

#if defined(FW_0300)
#include "3_00.h"
#elif defined(FW_0310)
#include "3_10.h"
#elif defined(FW_0320)
#include "3_20.h"
#elif defined(FW_0321)
#include "3_21.h"
#elif defined(FW_0400)
#include "4_00.h"
#elif defined(FW_0402)
#include "4_02.h"
#elif defined(FW_0403)
#include "4_03.h"
#elif defined(FW_0450)
#include "4_50.h"
#elif defined(FW_0451)
#include "4_51.h"
#elif defined(FW_0900)
#include "9_00.h"
#elif defined(FW_0960)
#include "9_60.h"
#elif defined(FW_1000)
#include "10_00.h"
#elif defined(FW_1020)
#include "10_20.h"
#elif defined(FW_1040)
#include "10_40.h"
#elif defined(FW_1060)
#include "10_60.h"
#elif defined(FW_1100)
#include "11_00.h"
#elif defined(FW_1120)
#include "11_20.h"
#elif defined(FW_1140)
#include "11_40.h"
#elif defined(FW_1160)
#include "11_60.h"
#elif defined(FW_1200)
#include "12_00.h"
#elif defined(FW_1202)
#include "12_02.h"
#elif defined(FW_1220)
#include "12_20.h"
#elif defined(FW_1240)
#include "12_40.h"
#elif defined(FW_1260)
#include "12_60.h"
#elif defined(FW_1270)
#include "12_70.h"
#elif defined(FW_1300)
#include "13_00.h"
#elif defined(FW_1320)
#include "13_20.h"
#elif defined(FW_1340)
#include "13_40.h"
#elif defined(FW_1342)
#include "13_42.h"
#elif defined(FW_1360)
#include "13_60.h"
#else
#error "No firmware selected. Define FW_XXXX (e.g. -DFW_1140)"
#endif
