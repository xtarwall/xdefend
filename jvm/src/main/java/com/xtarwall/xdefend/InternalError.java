package com.xtarwall.xdefend;

/** {@link Options#onInternalError}: what happens to a request the guard itself fails on. */
public enum InternalError {
    /** the request goes through */
    ALLOW,
    /** the request is answered 403 in block mode; observe mode never refuses */
    REFUSE
}
