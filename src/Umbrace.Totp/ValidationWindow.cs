namespace Umbrace.Totp;

/// <summary>
/// Defines how many time steps to accept either side of the current step during validation,
/// to account for network delay and clock drift between client and server.
/// </summary>
/// <remarks>
/// The default value of this struct (<c>default(ValidationWindow)</c>) accepts only the current
/// time step, which is the strictest and most secure option. Use <see cref="Default"/> for the
/// RFC 6238 recommended drift tolerance of ±1 step.
/// </remarks>
public readonly record struct ValidationWindow
{
    /// <summary>
    /// The largest value accepted for <see cref="LookBehind"/> or <see cref="LookAhead"/>.
    /// Each additional step costs one HMAC computation and increases the chance of a guessed
    /// code being accepted, so unbounded windows would allow both brute-force amplification
    /// and denial of service.
    /// </summary>
    public const int MaxSteps = 100;

    /// <summary>
    /// Number of time steps before the current step to accept. Default: 0.
    /// Must be between 0 and <see cref="MaxSteps"/> (inclusive).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when set to a negative value or a value greater than <see cref="MaxSteps"/>.
    /// </exception>
    public int LookBehind
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value, nameof(LookBehind));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxSteps, nameof(LookBehind));
            field = value;
        }
    }

    /// <summary>
    /// Number of time steps after the current step to accept. Default: 0.
    /// Must be between 0 and <see cref="MaxSteps"/> (inclusive).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when set to a negative value or a value greater than <see cref="MaxSteps"/>.
    /// </exception>
    public int LookAhead
    {
        get;
        init
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value, nameof(LookAhead));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxSteps, nameof(LookAhead));
            field = value;
        }
    }

    /// <summary>
    /// RFC 6238 Section 5.2 recommended window: one step behind and one step ahead.
    /// With the default 30-second time step this tolerates up to ±30 seconds of clock drift.
    /// </summary>
    public static ValidationWindow Default { get; } = new() { LookBehind = 1, LookAhead = 1 };
}