using IamCore;
using Xunit;

namespace IamCore.Tests;

public class IamCoreTests
{
    [Fact]
    public void ScimFilterAndGroupReconciliationWorkDeterministically()
    {
        var scim = new ScimDirectoryService();
        scim.UpsertUser(new ScimUser("u1", "ada@deepl.example", "ada@deepl.example", true, "IAM", ["sso-admins", "eng"]));
        scim.UpsertUser(new ScimUser("u2", "linus@deepl.example", "linus@deepl.example", true, "Platform", ["eng"]));
        scim.UpsertUser(new ScimUser("u3", "grace@vendor.example", "grace@vendor.example", false, "IAM", ["eng"]));

        var activeIam = scim.Query("active eq true and email co \"@deepl.example\" and department eq \"IAM\"");
        Assert.Single(activeIam);
        Assert.Equal("u1", activeIam[0].Id);

        var plan = scim.ComputeGroupReconciliation("eng", ["u1", "u4"]);
        Assert.Equal(["u4"], plan.ToAdd);
        Assert.Equal(["u2"], plan.ToRemove);

        var deprov = scim.DeactivateUser("u2");
        Assert.NotNull(deprov);
        Assert.False(deprov!.Active);
        Assert.Empty(deprov.Groups);
    }

    [Fact]
    public void OidcPkceAndRefreshFamilyReuseRevokesEntireFamily()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra";
        var challenge = OidcSessionService.ComputeS256Challenge(verifier);
        Assert.True(OidcSessionService.VerifyPkceS256(verifier, challenge));
        Assert.False(OidcSessionService.VerifyPkceS256(verifier + "tampered", challenge));

        var oidc = new OidcSessionService();
        oidc.IssueSession("sess_1", "fam_alpha", "rt_gen1");
        var gen2 = oidc.RotateRefreshToken("rt_gen1", "rt_gen2");
        Assert.Equal(2, gen2.Generation);
        Assert.True(oidc.IsSessionActive("rt_gen2"));
        Assert.False(oidc.IsSessionActive("rt_gen1"));

        // Replay of old token triggers full family revocation
        Assert.Throws<InvalidOperationException>(() => oidc.RotateRefreshToken("rt_gen1", "rt_attacker"));
        Assert.False(oidc.IsSessionActive("rt_gen2"));
    }

    [Fact]
    public void SovereignPreflightBlocksUnsafeAirGappedConfigAndPassesHardenedBundle()
    {
        var unsafeSpec = new SovereignDeploymentSpec("defense-uk", true, false, "short", "http://sso.local", null, 300);
        var bad = SovereignPreflightValidator.Evaluate(unsafeSpec);
        Assert.False(bad.Ready);
        Assert.Equal(5, bad.Blockers.Count);

        var safeSpec = new SovereignDeploymentSpec(
            "defense-uk",
            true,
            true,
            "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b",
            "https://sso.sovereign.internal",
            "/etc/ssl/certs/sovereign-root-ca.pem",
            60);
        var ok = SovereignPreflightValidator.Evaluate(safeSpec);
        Assert.True(ok.Ready);
        Assert.Empty(ok.Blockers);
    }

    [Fact]
    public void QuickstartRunnerExecutesScimOidcAndSovereignFlowsDeterministically()
    {
        var summary = IamQuickstartRunner.RunBaselineSmoke();
        Assert.Equal(1, summary.ActiveScopedUsers);
        Assert.Equal(1, summary.GroupAdditions);
        Assert.Equal(1, summary.GroupRemovals);
        Assert.True(summary.PkceVerified);
        Assert.True(summary.ReplayRevokedSession);
        Assert.True(summary.UnsafePreflightBlocked);
        Assert.Equal(5, summary.UnsafeBlockerCount);
        Assert.True(summary.HardenedPreflightReady);
    }

    [Fact]
    public void ScimConflictEmptyUsernameAndMalformedFilterThrowExplicitErrors()
    {
        var scim = new ScimDirectoryService();
        scim.UpsertUser(new ScimUser("u1", "ada@acme.internal", "ada@acme.internal", true, "IAM", []));

        Assert.Throws<ArgumentException>(() =>
            scim.UpsertUser(new ScimUser("u2", "   ", "blank@acme.internal", true, "IAM", [])));
        Assert.Throws<InvalidOperationException>(() =>
            scim.UpsertUser(new ScimUser("u2", "ada@acme.internal", "other@acme.internal", true, "IAM", [])));
        Assert.Throws<FormatException>(() => scim.Query("invalidfilter"));
        Assert.Null(scim.DeactivateUser("missing-id"));
    }

    [Fact]
    public void OidcShortVerifierUnknownRefreshTokenAndConsentAuditBehaveSafely()
    {
        var challenge = OidcSessionService.ComputeS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra");
        Assert.False(OidcSessionService.VerifyPkceS256("too-short", challenge));

        var oidc = new OidcSessionService();
        Assert.Throws<UnauthorizedAccessException>(() => oidc.RotateRefreshToken("unknown-rt", "next-rt"));

        var ts = new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);
        var rec = oidc.RecordConsent("u1", "org-a", ["profile", "openid", "openid"], ts);
        Assert.Equal(["openid", "profile"], rec.Scopes);
        Assert.Single(oidc.GetConsentAudit("org-a"));
        Assert.Empty(oidc.GetConsentAudit("org-other"));
    }
}
