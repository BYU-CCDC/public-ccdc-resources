# Distribution settings read by the module (no network). The download base URL lives only here and in loader.ps1;
# Tests/DistributionUrl.Tests.ps1 fails if the two differ. No trailing slash: callers append "/<file>".
@{
    CcdcBaseUrl = 'https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/windows'
}
