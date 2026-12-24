@{
    # Single source of truth for the LOCAL firewall hardening port catalog: the baseline that
    # is always allowed, the service profiles (remote management included) the operator
    # can pick, and a label for every port shown. Literal-only (Import-PowerShellDataFile safe).
    # Read it through Get-FirewallProfileCatalog (Private/FirewallProfiles.ps1), never directly.
    #
    # The domain side does not read this file: its rules live inside the GPO backups
    # (GPO-Core.zip / GPO-Additional.zip). tests/FirewallProfiles.Tests.ps1 pins the two
    # together so the numbers cannot drift; every deliberate difference is listed there.
    #
    # Entry shape (Baseline.Inbound/Outbound and Profiles.<Name>.Inbound/Outbound):
    #   Name      short rule label
    #   Protocol  TCP | UDP | ICMPv4 | ICMPv6
    #   Ports     array of strings; a range is 'low-high'. Omitted for ICMP.
    #   IcmpType  ICMP entries only (8 = IPv4 echo request, 128 = IPv6 echo request)
    #   Scope     Baseline only: All | DomainJoined | DC | Splunk
    #   Remote    Profile level: $true = remote management (lockout safety only; see below)
    #   Optional  Profile entries only: $true = offered as an extra, not applied by default
    #   Note      free text for maintainers
    Version = 1

    Baseline = @{
        Inbound = @(
            @{ Name = 'DHCP client'; Protocol = 'UDP'; Ports = @('68'); Scope = 'All' }
            @{ Name = 'DHCP server'; Protocol = 'UDP'; Ports = @('67'); Scope = 'DC'; Note = 'Not in the domain DC GPO; kept from the old Set-FirewallConfiguration AD port list.' }
            @{ Name = 'DNS'; Protocol = 'TCP'; Ports = @('53'); Scope = 'DC' }
            @{ Name = 'DNS'; Protocol = 'UDP'; Ports = @('53'); Scope = 'DC' }
            @{ Name = 'Kerberos'; Protocol = 'TCP'; Ports = @('88'); Scope = 'DC' }
            @{ Name = 'Kerberos'; Protocol = 'UDP'; Ports = @('88'); Scope = 'DC' }
            @{ Name = 'Kerberos password change'; Protocol = 'TCP'; Ports = @('464'); Scope = 'DC' }
            @{ Name = 'Kerberos password change'; Protocol = 'UDP'; Ports = @('464'); Scope = 'DC' }
            @{ Name = 'LDAP'; Protocol = 'TCP'; Ports = @('389'); Scope = 'DC' }
            @{ Name = 'LDAP'; Protocol = 'UDP'; Ports = @('389'); Scope = 'DC' }
            @{ Name = 'LDAPS'; Protocol = 'TCP'; Ports = @('636'); Scope = 'DC' }
            @{ Name = 'Global Catalog'; Protocol = 'TCP'; Ports = @('3268', '3269'); Scope = 'DC' }
            @{ Name = 'SMB'; Protocol = 'TCP'; Ports = @('139', '445'); Scope = 'DC'; Note = 'Domain DC baseline scopes 139/445 to LocalSubnet.' }
            @{ Name = 'NTP'; Protocol = 'UDP'; Ports = @('123'); Scope = 'DC' }
            @{ Name = 'RPC endpoint mapper'; Protocol = 'TCP'; Ports = @('135'); Scope = 'DC' }
            @{ Name = 'RPC dynamic'; Protocol = 'TCP'; Ports = @('49152-65535'); Scope = 'DC'; Note = 'Domain DC baseline allows dynamic RPC per program (lsass, dns, dfsrs), not by port range.' }
        )
        Outbound = @(
            @{ Name = 'DNS'; Protocol = 'TCP'; Ports = @('53'); Scope = 'All' }
            @{ Name = 'DNS'; Protocol = 'UDP'; Ports = @('53'); Scope = 'All' }
            @{ Name = 'DHCP'; Protocol = 'UDP'; Ports = @('67'); Scope = 'All' }
            @{ Name = 'NTP'; Protocol = 'UDP'; Ports = @('123'); Scope = 'All' }
            @{ Name = 'Web browsing'; Protocol = 'TCP'; Ports = @('80', '443'); Scope = 'All' }
            @{ Name = 'ICMP echo'; Protocol = 'ICMPv4'; IcmpType = 8; Scope = 'All' }
            @{ Name = 'Kerberos'; Protocol = 'TCP'; Ports = @('88'); Scope = 'DomainJoined' }
            @{ Name = 'Kerberos'; Protocol = 'UDP'; Ports = @('88'); Scope = 'DomainJoined' }
            @{ Name = 'LDAP'; Protocol = 'TCP'; Ports = @('389'); Scope = 'DomainJoined' }
            @{ Name = 'LDAP'; Protocol = 'UDP'; Ports = @('389'); Scope = 'DomainJoined' }
            @{ Name = 'LDAPS'; Protocol = 'TCP'; Ports = @('636'); Scope = 'DomainJoined' }
            @{ Name = 'Global Catalog'; Protocol = 'TCP'; Ports = @('3268', '3269'); Scope = 'DomainJoined' }
            @{ Name = 'SMB'; Protocol = 'TCP'; Ports = @('445'); Scope = 'DomainJoined' }
            @{ Name = 'RPC endpoint mapper'; Protocol = 'TCP'; Ports = @('135'); Scope = 'DomainJoined' }
            @{ Name = 'RPC dynamic'; Protocol = 'TCP'; Ports = @('49152-65535'); Scope = 'DomainJoined'; Note = 'Domain GPO scopes 135 + 49152-65535 to the DC addresses.' }
            @{ Name = 'Splunk forwarding'; Protocol = 'TCP'; Ports = @('9997'); Scope = 'Splunk' }
            @{ Name = 'Splunk web'; Protocol = 'TCP'; Ports = @('8000'); Scope = 'Splunk' }
        )
    }

    Profiles = @{
        Web = @{
            Order = 1; Label = 'Web server (IIS/Apache/XAMPP)'
            Inbound = @( @{ Name = 'HTTP/HTTPS'; Protocol = 'TCP'; Ports = @('80', '443') } )
        }
        Mail = @{
            Order = 2; Label = 'Mail server (SMTP/IMAP/POP3)'
            Inbound = @(
                @{ Name = 'Mail and webmail'; Protocol = 'TCP'; Ports = @('25', '80', '443', '143', '993', '110', '995', '587') }
            )
            Outbound = @( @{ Name = 'Outbound mail'; Protocol = 'TCP'; Ports = @('25') } )
        }
        DNS = @{
            Order = 3; Label = 'DNS server'
            Inbound = @(
                @{ Name = 'DNS'; Protocol = 'TCP'; Ports = @('53') }
                @{ Name = 'DNS'; Protocol = 'UDP'; Ports = @('53') }
            )
        }
        FTP = @{
            Order = 4; Label = 'FTP server'
            Inbound = @(
                @{ Name = 'FTP control'; Protocol = 'TCP'; Ports = @('21') }
                @{ Name = 'FTP passive data'; Protocol = 'TCP'; Ports = @('50000-50100'); Note = 'Matches the IIS passive range the domain FTP role documents (the domain GPO itself is service-scoped to ftpsvc on 1024-65535).' }
            )
            Outbound = @( @{ Name = 'FTP active data'; Protocol = 'TCP'; Ports = @('20') } )
        }
        SMB = @{
            Order = 5; Label = 'File sharing (SMB)'
            Inbound = @( @{ Name = 'SMB'; Protocol = 'TCP'; Ports = @('445') } )
        }
        MSSQL = @{
            Order = 6; Label = 'Microsoft SQL Server'
            Inbound = @(
                @{ Name = 'MSSQL'; Protocol = 'TCP'; Ports = @('1433') }
                @{ Name = 'SQL Browser'; Protocol = 'UDP'; Ports = @('1434'); Optional = $true }
            )
        }
        MySQL = @{
            Order = 7; Label = 'MySQL / MariaDB'
            Inbound = @(
                @{ Name = 'MySQL/MariaDB'; Protocol = 'TCP'; Ports = @('3306') }
                @{ Name = 'MySQL X protocol'; Protocol = 'TCP'; Ports = @('33060'); Optional = $true }
            )
        }
        PostgreSQL = @{
            Order = 8; Label = 'PostgreSQL'
            Inbound = @( @{ Name = 'PostgreSQL'; Protocol = 'TCP'; Ports = @('5432') } )
        }
        SNMP = @{
            Order = 9; Label = 'SNMP'
            Inbound = @( @{ Name = 'SNMP query'; Protocol = 'UDP'; Ports = @('161') } )
            Outbound = @( @{ Name = 'SNMP traps'; Protocol = 'UDP'; Ports = @('162'); Optional = $true; Note = 'Traps are sent outbound; the domain SNMP role allows 162 too, but only needed when a trap receiver is used.' } )
        }
        Ping = @{
            Order = 10; Label = 'Ping (ICMP echo reply)'
            Inbound = @(
                @{ Name = 'ICMPv4 echo'; Protocol = 'ICMPv4'; IcmpType = 8 }
                @{ Name = 'ICMPv6 echo'; Protocol = 'ICMPv6'; IcmpType = 128 }
            )
        }
        # Remote management: ordinary profiles (same list, same selection, same rules). Remote = $true
        # marks them only for the remote-access handling (the firewall allow
        # that stays or goes). Never pre-selected; choosing none closes all remote access.
        SSH = @{
            Order = 11; Label = 'Remote access: SSH'; Remote = $true
            Inbound = @( @{ Name = 'SSH'; Protocol = 'TCP'; Ports = @('22') } )
        }
        RDP = @{
            Order = 12; Label = 'Remote access: Remote Desktop'; Remote = $true
            Inbound = @( @{ Name = 'RDP'; Protocol = 'TCP'; Ports = @('3389') } )
        }
        WinRM = @{
            Order = 13; Label = 'Remote access: WinRM/PowerShell remoting'; Remote = $true
            Inbound = @( @{ Name = 'WinRM'; Protocol = 'TCP'; Ports = @('5985', '5986') } )
        }
    }

    # Port labels for everything the flow shows or logs (replaces Data/ports.json). Keys are
    # strings: a single port or a 'low-high' range exactly as written in Ports above.
    Labels = @{
        '20' = 'FTP data'
        '21' = 'FTP'
        '22' = 'SSH'
        '25' = 'SMTP'
        '53' = 'DNS'
        '67' = 'DHCP server'
        '68' = 'DHCP client'
        '80' = 'HTTP'
        '88' = 'Kerberos'
        '110' = 'POP3'
        '123' = 'NTP'
        '135' = 'RPC endpoint mapper'
        '139' = 'NetBIOS session'
        '143' = 'IMAP'
        '161' = 'SNMP'
        '162' = 'SNMP trap'
        '389' = 'LDAP'
        '443' = 'HTTPS'
        '445' = 'SMB'
        '464' = 'Kerberos password change'
        '587' = 'SMTP submission'
        '636' = 'LDAPS'
        '993' = 'IMAPS'
        '995' = 'POP3S'
        '1433' = 'MSSQL'
        '1434' = 'SQL Browser'
        '3268' = 'Global Catalog'
        '3269' = 'Global Catalog (SSL)'
        '3306' = 'MySQL/MariaDB'
        '3389' = 'RDP'
        '5432' = 'PostgreSQL'
        '5985' = 'WinRM-HTTP'
        '5986' = 'WinRM-HTTPS'
        '8000' = 'Splunk web'
        '9997' = 'Splunk forwarding'
        '33060' = 'MySQL X protocol'
        '49152-65535' = 'RPC dynamic'
        '50000-50100' = 'FTP passive data'
    }
}
