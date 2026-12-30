export const MAX_VENUE_FILE_BYTES = 512 * 1024;

// JSON can use six ASCII bytes per input byte (for example "\u0000"). An edit can
// supply both the entire old file and the entire replacement; leave room for paths and routing.
const VENUE_FILE_ENVELOPE_BYTES = 128 * 1024;
export const MAX_VENUE_FILE_REQUEST_BYTES = 2 * 6 * MAX_VENUE_FILE_BYTES + VENUE_FILE_ENVELOPE_BYTES;
export const MAX_VENUE_FILE_REPLY_BYTES = 6 * MAX_VENUE_FILE_BYTES + VENUE_FILE_ENVELOPE_BYTES;
