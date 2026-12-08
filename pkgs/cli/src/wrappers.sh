_seccy_refresh() {
    local next
    next=$(_seccy_w active --path) || return
    if [[ $next != "$PATH" ]]; then export PATH="$next"; fi
}
_seccy_apply() { _seccy_state=$1; _seccy_refresh; }
seccy() {
    if [[ ${1-} == w || ${1-} == wrappers ]]; then
        case ${2-} in
            activate|deactivate|reset)
                local reply
                reply=$(_seccy_w "${@:2}") || return
                case $reply in
                    '_seccy_apply '*) _seccy_apply "${reply#_seccy_apply }";;
                    *) printf '%s\n' "$reply";;
                esac
                return;;
            add) _seccy_w "${@:2}" && _seccy_refresh; return;;
            *) _seccy_w "${@:2}"; return;;
        esac
    fi
    command seccy "$@"
}
if [[ -n ${ZSH_VERSION-} ]]; then
    autoload -Uz add-zsh-hook
    add-zsh-hook chpwd _seccy_refresh
    add-zsh-hook precmd _seccy_refresh
else
    # Bash has no chpwd hook; refresh before the next command even in `cd x && tool`.
    for _seccy_nav in cd pushd popd; do
        if [[ $(type -t "$_seccy_nav") == builtin ]]; then
            eval "function $_seccy_nav { builtin $_seccy_nav \"\$@\" && _seccy_refresh; }"
        fi
    done
    unset _seccy_nav
    # Also cover existing navigation functions and explicit `builtin cd`.
    # Leave existing prompt handlers first so they still see the command status.
    _seccy_prompt() {
        local previous=$?
        _seccy_refresh
        return "$previous"
    }
    if [[ $- == *i* && ${_seccy_prompt_installed-} != yes ]]; then
        if [[ $(declare -p PROMPT_COMMAND 2>/dev/null) == "declare -a "* ]]; then
            PROMPT_COMMAND+=(_seccy_prompt)
        else
            PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND$'\n'}_seccy_prompt"
        fi
        _seccy_prompt_installed=yes
    fi
fi
_seccy_refresh
