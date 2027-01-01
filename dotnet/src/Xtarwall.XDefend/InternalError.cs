#nullable disable

namespace Xtarwall.XDefend;

/// <summary><see cref="Options.OnInternalError"/>: what happens to a request the guard itself fails on.</summary>
public enum InternalError
{
    /// <summary>The request goes through.</summary>
    Allow,

    /// <summary>The request is answered 403 in block mode; observe mode never refuses.</summary>
    Refuse,
}
