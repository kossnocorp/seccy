function _seccy_refresh --on-variable PWD
    set -l names (_seccy_w active)
    or return
    for name in $_seccy_owned
        functions -e $name
    end
    set -g _seccy_owned
    for name in $names
        if functions -q $name; or builtin -q $name; or contains -- $name if else end for while switch case begin function and or not time command exec
            printf 'seccy: skipping %s (shell command already exists)\n' $name >&2
            continue
        end
        function $name --inherit-variable name
            _seccy_w run $name -- $argv
        end
        set -ga _seccy_owned $name
    end
end
function _seccy_apply
    set -g _seccy_state $argv[1]
    _seccy_refresh
end
function seccy
    if contains -- "$argv[1]" w wrappers
        switch "$argv[2]"
            case activate deactivate reset
                set -l reply (_seccy_w $argv[2..])
                or return
                if test (count $reply) -eq 1; and string match -qr '^_seccy_apply [A-Za-z0-9_-]+$' -- "$reply"
                    _seccy_apply (string replace '_seccy_apply ' '' -- "$reply")
                else
                    printf '%s\n' $reply
                end
            case add
                _seccy_w $argv[2..]; and _seccy_refresh
            case '*'
                _seccy_w $argv[2..]
        end
    else
        command seccy $argv
    end
end
_seccy_refresh
