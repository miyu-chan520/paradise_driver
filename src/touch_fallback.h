/* SPDX-License-Identifier: GPL-2.0 */
#ifndef PARADISE_TOUCH_FALLBACK_H
#define PARADISE_TOUCH_FALLBACK_H

/*
 * Target kernel has no vendor sec_ts.h (PARADISE_HAVE_SEC_TS == 0).
 * The driver's generic touch path resolves the touchscreen input_dev by name
 * from input_dev_list and reads only struct input_dev capability bitmaps;
 * no vendor sec_ts_data layout is referenced.
 */

#endif /* PARADISE_TOUCH_FALLBACK_H */
