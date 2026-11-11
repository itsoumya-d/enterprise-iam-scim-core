namespace IamCore;

public sealed record ScimUser(
    string Id,
    string UserName,
    string Email,
    bool Active,
    string Department,
    IReadOnlyList<string> Groups);

public sealed record ScimGroupSyncPlan(
    string GroupName,
    IReadOnlyList<string> ToAdd,
    IReadOnlyList<string> ToRemove);

/// <summary>
/// RFC 7644 SCIM 2.0 filter parser, idempotent user provisioning store, and RBAC group reconciler.
/// </summary>
public sealed class ScimDirectoryService
{
    private readonly Dictionary<string, ScimUser> _users = new(StringComparer.OrdinalIgnoreCase);

    public ScimUser UpsertUser(ScimUser user)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(user.UserName);
        if (_users.Values.FirstOrDefault(u => string.Equals(u.UserName, user.UserName, StringComparison.OrdinalIgnoreCase)) is { } existing &&
            !string.Equals(existing.Id, user.Id, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Conflict: userName '{user.UserName}' is already bound to '{existing.Id}'.");
        }
        _users[user.Id] = user;
        return user;
    }

    public ScimUser? DeactivateUser(string id)
    {
        if (!_users.TryGetValue(id, out var current)) return null;
        var deactivated = current with { Active = false, Groups = Array.Empty<string>() };
        _users[id] = deactivated;
        return deactivated;
    }

    /// <summary>
    /// Evaluates core SCIM RFC 7644 filter clauses combined with 'and': eq, co, sw.
    /// Example: active eq true and email co "@deepl.com"
    /// </summary>
    public IReadOnlyList<ScimUser> Query(string filter)
    {
        if (string.IsNullOrWhiteSpace(filter)) return _users.Values.ToList();
        var clauses = filter.Split(" and ", StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        return _users.Values.Where(u => clauses.All(c => MatchesClause(u, c))).ToList();
    }

    public ScimGroupSyncPlan ComputeGroupReconciliation(string groupName, IEnumerable<string> desiredUserIds)
    {
        var desired = new HashSet<string>(desiredUserIds, StringComparer.Ordinal);
        var current = _users.Values
            .Where(u => u.Active && u.Groups.Contains(groupName, StringComparer.OrdinalIgnoreCase))
            .Select(u => u.Id)
            .ToHashSet(StringComparer.Ordinal);

        return new ScimGroupSyncPlan(
            groupName,
            desired.Except(current).OrderBy(x => x, StringComparer.Ordinal).ToList(),
            current.Except(desired).OrderBy(x => x, StringComparer.Ordinal).ToList());
    }

    private static bool MatchesClause(ScimUser user, string clause)
    {
        var parts = clause.Split(' ', 3, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 3) throw new FormatException($"Unsupported SCIM filter clause: {clause}");

        var attr = parts[0].ToLowerInvariant();
        var op = parts[1].ToLowerInvariant();
        var rawVal = parts[2].Trim('"');

        return attr switch
        {
            "active" when op == "eq" && bool.TryParse(rawVal, out var b) => user.Active == b,
            "username" => CompareString(user.UserName, op, rawVal),
            "email" or "emails.value" => CompareString(user.Email, op, rawVal),
            "department" => CompareString(user.Department, op, rawVal),
            _ => throw new FormatException($"Unsupported SCIM attribute/operator: {attr} {op}")
        };
    }

    private static bool CompareString(string actual, string op, string expected) => op switch
    {
        "eq" => string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase),
        "co" => actual.Contains(expected, StringComparison.OrdinalIgnoreCase),
        "sw" => actual.StartsWith(expected, StringComparison.OrdinalIgnoreCase),
        _ => throw new FormatException($"Unsupported string operator '{op}'")
    };
}
