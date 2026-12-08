namespace IamCore;

public sealed record QuickstartSummary(
    int ActiveScopedUsers,
    int GroupAdditions,
    int GroupRemovals,
    bool PkceVerified,
    bool ReplayRevokedSession,
    bool UnsafePreflightBlocked,
    int UnsafeBlockerCount,
    bool HardenedPreflightReady);

/// <summary>
/// Executes a self-contained SCIM 2.0, OIDC PKCE/replay defense, and sovereign preflight smoke flow.
/// </summary>
public static class IamQuickstartRunner
{
    public static QuickstartSummary RunBaselineSmoke()
    {
        var scim = new ScimDirectoryService();
        scim.UpsertUser(new ScimUser("u1", "ada@acme.internal", "ada@acme.internal", true, "Security", ["iam-admins", "eng"]));
        scim.UpsertUser(new ScimUser("u2", "linus@acme.internal", "linus@acme.internal", true, "Platform", ["eng"]));
        var scoped = scim.Query("active eq true and department eq \"Security\"");
        var plan = scim.ComputeGroupReconciliation("eng", ["u1", "u3"]);

        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra";
        var challenge = OidcSessionService.ComputeS256Challenge(verifier);
        var pkceOk = OidcSessionService.VerifyPkceS256(verifier, challenge);

        var oidc = new OidcSessionService();
        oidc.IssueSession("sess_boot", "fam_boot", "rt_1");
        oidc.RotateRefreshToken("rt_1", "rt_2");
        bool replayRevoked = false;
        try
        {
            oidc.RotateRefreshToken("rt_1", "rt_replay");
        }
        catch (InvalidOperationException)
        {
            replayRevoked = !oidc.IsSessionActive("rt_2");
        }

        var unsafeReport = SovereignPreflightValidator.Evaluate(
            new SovereignDeploymentSpec("airgap-prod", true, false, "short", "http://idp.local", null, 300));
        var hardenedReport = SovereignPreflightValidator.Evaluate(
            new SovereignDeploymentSpec(
                "airgap-prod",
                true,
                true,
                "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b",
                "https://sso.sovereign.internal",
                "/etc/ssl/certs/sovereign-root-ca.pem",
                60));

        return new QuickstartSummary(
            scoped.Count,
            plan.ToAdd.Count,
            plan.ToRemove.Count,
            pkceOk,
            replayRevoked,
            !unsafeReport.Ready,
            unsafeReport.Blockers.Count,
            hardenedReport.Ready);
    }
}
