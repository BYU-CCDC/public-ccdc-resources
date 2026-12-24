#Requires -Version 5.1

# AdminPrincipal.ps1 - Built-in admin principal test (not exported) used by Remove-AdminUsers.

# The built-in Administrator account (RID 500), matched by SID so a renamed account is
# still protected. Domain Admins is also preserved as a member of the DC's built-in
# Administrators group; other administrator memberships are still cleaned below.
function Test-BuiltInAdminPrincipal {
    param($Member)
    "$($Member.SID)" -match '-500$'
}
