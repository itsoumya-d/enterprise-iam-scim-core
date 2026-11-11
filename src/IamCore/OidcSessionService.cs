using System.Security.Cryptography;
using System.Text;

namespace IamCore;

public sealed record SessionTokenPair(string SessionId, string FamilyId, string RefreshToken, int Generation, bool Revoked = false);

public sealed record ConsentRecord(string UserId, string OrgId, IReadOnlyList<string> Scopes, DateTimeOffset GrantedAtUtc);

/// <summary>
/// OIDC PKCE (S256) verifier, refresh token family rotation with replay reuse detection, and multi-tenant consent ledger.
/// </summary>
public sealed class OidcSessionService
{
    private readonly Dictionary<string, SessionTokenPair> _tokens = new(StringComparer.Ordinal);
    private readonly List<ConsentRecord> _consents = new();

    public static string ComputeS256Challenge(string codeVerifier)
    {
        var bytes = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        return Base64UrlEncode(bytes);
    }

    public static bool VerifyPkceS256(string codeVerifier, string codeChallenge)
    {
        if (string.IsNullOrWhiteSpace(codeVerifier) || codeVerifier.Length < 43) return false;
        var computed = ComputeS256Challenge(codeVerifier);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(computed),
            Encoding.ASCII.GetBytes(codeChallenge));
    }

    public SessionTokenPair IssueSession(string sessionId, string familyId, string refreshToken)
    {
        var pair = new SessionTokenPair(sessionId, familyId, refreshToken, 1, Revoked: false);
        _tokens[refreshToken] = pair;
        return pair;
    }

    /// <summary>
    /// Rotates a refresh token. If an already-rotated token is replayed, revokes the entire token family immediately.
    /// </summary>
    public SessionTokenPair RotateRefreshToken(string presentedToken, string nextToken)
    {
        if (!_tokens.TryGetValue(presentedToken, out var current))
        {
            throw new UnauthorizedAccessException("Unknown refresh token.");
        }

        if (current.Revoked)
        {
            RevokeFamily(current.FamilyId);
            throw new InvalidOperationException($"Refresh token reuse detected; revoked entire family '{current.FamilyId}'.");
        }

        _tokens[presentedToken] = current with { Revoked = true };
        var rotated = new SessionTokenPair(current.SessionId, current.FamilyId, nextToken, current.Generation + 1, Revoked: false);
        _tokens[nextToken] = rotated;
        return rotated;
    }

    public bool IsSessionActive(string token) => _tokens.TryGetValue(token, out var pair) && !pair.Revoked;

    public ConsentRecord RecordConsent(string userId, string orgId, IEnumerable<string> scopes, DateTimeOffset timestampUtc)
    {
        var rec = new ConsentRecord(userId, orgId, scopes.Distinct(StringComparer.Ordinal).OrderBy(x => x).ToList(), timestampUtc);
        _consents.Add(rec);
        return rec;
    }

    public IReadOnlyList<ConsentRecord> GetConsentAudit(string orgId) =>
        _consents.Where(c => string.Equals(c.OrgId, orgId, StringComparison.Ordinal)).ToList();

    private void RevokeFamily(string familyId)
    {
        foreach (var key in _tokens.Where(kv => kv.Value.FamilyId == familyId).Select(kv => kv.Key).ToList())
        {
            _tokens[key] = _tokens[key] with { Revoked = true };
        }
    }

    private static string Base64UrlEncode(byte[] input) =>
        Convert.ToBase64String(input).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
