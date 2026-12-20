// The size limits of the approval dialogs. A leaf module: it imports nothing, so core/types.ts and
// gate/messages.ts can both use it without forming an import cycle.

/**
 * A dialog lists at most MAX_WRITES_PER_DIALOG writes, one line each, plus DIALOG_OVERHEAD_LINES: up to
 * 2 header lines (rotate), 1 blank line and up to 2 footer lines (the clipboard note and the "Always
 * approve here" note). 20 + 5 = 25: a full rotate that reads the clipboard and writes to new places fits.
 * A line may hold 420 characters (long paths, AWS role and key references) and the whole text 6000; past
 * any limit zks refuses with dialog_too_long and shows nothing, it never cuts a line.
 */
export const MAX_WRITES_PER_DIALOG = 20;
export const DIALOG_OVERHEAD_LINES = 5;
export const MAX_DIALOG_LINES = MAX_WRITES_PER_DIALOG + DIALOG_OVERHEAD_LINES;
export const DIALOG_LINE_LIMIT = 420;
