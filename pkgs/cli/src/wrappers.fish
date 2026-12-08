function _seccy_refresh --on-variable PWD
    set -l next (_seccy_w active --path)
    or return
    if test "$next" != (string join : -- $PATH)
        set -gx PATH (string split : -- "$next")
    end
end
function _seccy_prompt --on-event fish_prompt
    _seccy_refresh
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
