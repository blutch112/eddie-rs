# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_eddie_rs_global_optspecs
    string join \n socket= config= v/verbose log-file= h/help V/version
end

function __fish_eddie_rs_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_eddie_rs_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_eddie_rs_using_subcommand
    set -l cmd (__fish_eddie_rs_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -s V -l version -d 'Print version'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "init" -d 'Configure AirVPN credentials (hidden prompt) then authenticate'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "login" -d 'Authenticate with AirVPN and cache the manifest and keys'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "servers" -d 'List AirVPN servers in a table, with filters'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "connect" -d 'Establish the tunnel through the root helper: fastest server, given server or local profile'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "disconnect" -d 'Remove the tunnel and restore DNS, routes and firewall'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "status" -d 'Show the tunnel state without revealing keys'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "validate" -d 'Validate a local WireGuard .conf profile without connecting'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "profiles" -d 'List AirVPN WireGuard keys and manage the default key'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "account" -d 'Show AirVPN account information (read-only)'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "apps" -d 'List installed applications and select which ones use the VPN (interactive checkboxes)'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "split" -d 'List installed applications and select which ones stay outside the VPN (interactive checkboxes)'
complete -c eddie-rs -n "__fish_eddie_rs_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l login -d 'AirVPN login (otherwise asked interactively)' -r
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l password-stdin -d 'Read the password from stdin instead of the terminal (scripts)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l force -d 'Replace an existing credentials file'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -l no-login -d 'Do not log in after writing the credentials'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand init" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand login" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand login" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand login" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand login" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand login" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l country -d 'Filter on country code (e.g. de, nl, ch)' -r
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l search -d 'Filter on name or city (substring, case-insensitive)' -r
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l limit -d 'Maximum number of servers displayed' -r
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -l refresh -d 'Reload the manifest from AirVPN (display only, not persisted)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand servers" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -s p -l profile -d 'Local WireGuard .conf profile instead of an AirVPN server' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l key -d 'AirVPN key name (default: configured key or single key)' -r
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l port -d 'WireGuard UDP port (default: first mode of the manifest)' -r
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l keep-lan -d 'Keep directly connected LAN subnets outside the tunnel (discovered by the root helper)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l kill-switch -d 'Enable the nftables Network Lock (block any traffic outside the tunnel)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l apps -d 'Application split tunnel: only the applications selected with \'eddie-rs apps\' use the VPN (their new connections); all other traffic including DNS stays direct'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -l split -d 'Inverse split tunnel: all traffic uses the VPN except the applications selected with \'eddie-rs split\', which keep the direct connection (their new connections); DNS goes through the tunnel'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand connect" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand disconnect" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand disconnect" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand disconnect" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand disconnect" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand disconnect" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand status" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand status" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand status" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand status" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand status" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand validate" -s p -l profile -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand validate" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand validate" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand validate" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand validate" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand validate" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -f -a "default" -d 'Set the default WireGuard key used by \'eddie-rs connect\''
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and not __fish_seen_subcommand_from default help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from default" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from default" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from default" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from default" -l clear -d 'Remove the default key'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from default" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from default" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from help" -f -a "default" -d 'Set the default WireGuard key used by \'eddie-rs connect\''
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand profiles; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand account" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand account" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand account" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand account" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand account" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "list" -d 'Print the application list with the current VPN selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "enable" -d 'Select applications (binary names) to route through the VPN'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "disable" -d 'Remove applications from the VPN selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "clear" -d 'Empty the VPN application selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from list" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from list" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from list" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from list" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from enable" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from enable" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from enable" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from enable" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from enable" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from disable" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from disable" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from disable" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from disable" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from disable" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from clear" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from clear" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from clear" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from clear" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from clear" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from help" -f -a "list" -d 'Print the application list with the current VPN selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from help" -f -a "enable" -d 'Select applications (binary names) to route through the VPN'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from help" -f -a "disable" -d 'Remove applications from the VPN selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from help" -f -a "clear" -d 'Empty the VPN application selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand apps; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "list" -d 'Print the application list with the current exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "enable" -d 'Select applications (binary names) to keep outside the VPN'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "disable" -d 'Remove applications from the exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "clear" -d 'Empty the VPN exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and not __fish_seen_subcommand_from list enable disable clear help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from list" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from list" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from list" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from list" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from enable" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from enable" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from enable" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from enable" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from enable" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from disable" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from disable" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from disable" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from disable" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from disable" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from clear" -l socket -d 'Unix socket of the root helper' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from clear" -l config -d 'AirVPN configuration file (default: ~/.config/eddie-rs/airvpn.toml)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from clear" -l log-file -d 'Write debug logs to this file (mode 0600)' -r -F
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from clear" -s v -l verbose -d 'Logging verbosity (-v: info, -vv: debug, -vvv: trace)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from clear" -s h -l help -d 'Print help'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from help" -f -a "list" -d 'Print the application list with the current exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from help" -f -a "enable" -d 'Select applications (binary names) to keep outside the VPN'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from help" -f -a "disable" -d 'Remove applications from the exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from help" -f -a "clear" -d 'Empty the VPN exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand split; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "init" -d 'Configure AirVPN credentials (hidden prompt) then authenticate'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "login" -d 'Authenticate with AirVPN and cache the manifest and keys'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "servers" -d 'List AirVPN servers in a table, with filters'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "connect" -d 'Establish the tunnel through the root helper: fastest server, given server or local profile'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "disconnect" -d 'Remove the tunnel and restore DNS, routes and firewall'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "status" -d 'Show the tunnel state without revealing keys'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "validate" -d 'Validate a local WireGuard .conf profile without connecting'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "profiles" -d 'List AirVPN WireGuard keys and manage the default key'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "account" -d 'Show AirVPN account information (read-only)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "apps" -d 'List installed applications and select which ones use the VPN (interactive checkboxes)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "split" -d 'List installed applications and select which ones stay outside the VPN (interactive checkboxes)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and not __fish_seen_subcommand_from init login servers connect disconnect status validate profiles account apps split help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from profiles" -f -a "default" -d 'Set the default WireGuard key used by \'eddie-rs connect\''
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from apps" -f -a "list" -d 'Print the application list with the current VPN selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from apps" -f -a "enable" -d 'Select applications (binary names) to route through the VPN'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from apps" -f -a "disable" -d 'Remove applications from the VPN selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from apps" -f -a "clear" -d 'Empty the VPN application selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from split" -f -a "list" -d 'Print the application list with the current exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from split" -f -a "enable" -d 'Select applications (binary names) to keep outside the VPN'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from split" -f -a "disable" -d 'Remove applications from the exclusion selection'
complete -c eddie-rs -n "__fish_eddie_rs_using_subcommand help; and __fish_seen_subcommand_from split" -f -a "clear" -d 'Empty the VPN exclusion selection'
