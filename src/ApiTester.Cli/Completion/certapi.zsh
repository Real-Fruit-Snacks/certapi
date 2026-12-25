# certapi tab completion for Zsh.
# Load with: source <(certapi completion zsh)
_certapi() {
    local cur="${words[CURRENT]}"
    local flag="--word"
    [[ -z "$cur" ]] && flag="--empty"
    local -a raw completions
    raw=("${(@f)$("${words[1]}" __complete "$flag" -- "${words[@]:1:CURRENT-1}" 2>/dev/null)}")
    local line val tip
    for line in "${raw[@]}"; do
        [[ -z "$line" ]] && continue
        val="${line%%$'\t'*}"
        tip="${line#*$'\t'}"
        if [[ "$val" == "$tip" ]]; then
            completions+=("$val")
        else
            completions+=("${val}:${tip}")
        fi
    done
    _describe 'certapi' completions
}
compdef _certapi certapi certapi.exe
