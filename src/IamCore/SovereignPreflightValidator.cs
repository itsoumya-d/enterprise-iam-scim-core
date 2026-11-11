namespace IamCore;

public sealed record SovereignDeploymentSpec(
    string EnvironmentName,
    bool AirGapped,
    bool EnforceTlsPostgres,
    string ScimBearerSecret,
    string OidcIssuerUrl,
    string? LocalCaBundlePath,
    int MaxClockSkewSeconds);

public sealed record PreflightReport(bool Ready, IReadOnlyList<string> Blockers);

/// <summary>
/// Validates regulated enterprise / sovereign cloud identity and deployment bundles before go-live.
/// </summary>
public static class SovereignPreflightValidator
{
    public static PreflightReport Evaluate(SovereignDeploymentSpec spec)
    {
        var blockers = new List<string>();
        if (!spec.EnforceTlsPostgres) blockers.Add("PostgreSQL TLS mode must be verify-full in regulated deployments.");
        if (string.IsNullOrWhiteSpace(spec.ScimBearerSecret) || spec.ScimBearerSecret.Length < 32)
            blockers.Add("SCIM bearer secret must be at least 32 characters.");
        if (!Uri.TryCreate(spec.OidcIssuerUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            blockers.Add("OIDC issuer must use HTTPS.");
        if (spec.AirGapped && string.IsNullOrWhiteSpace(spec.LocalCaBundlePath))
            blockers.Add("Air-gapped deployments require a bundled offline Root CA path.");
        if (spec.MaxClockSkewSeconds is < 0 or > 120)
            blockers.Add("JWT clock skew allowance must stay within 0..120 seconds.");

        return new PreflightReport(blockers.Count == 0, blockers);
    }
}
