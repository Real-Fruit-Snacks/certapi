# certapi tab completion for Bash (Git Bash / WSL).
# Load with: source <(certapi completion bash)
_certapi_complete() {
    local cur="${COMP_WORDS[COMP_CWORD]}" quote="" flag="--word" line
    # The word as it was typed: Shop\ A or "Shop A.
    case "$cur" in
        [\"\']*) quote="${cur:0:1}"; cur="${cur:1}" ;;
        *) cur="${cur//\\/}" ;;
    esac
    if [[ -z "$cur" ]]; then flag="--empty"; fi
    COMPREPLY=()
    # What comes back holds names out of files that others wrote. They are only text: nothing
    # here may expand them, which compgen -W would do.
    while IFS= read -r line; do
        line="${line%$'\r'}"
        line="${line%%$'\t'*}"
        [[ -z "$line" ]] && continue
        if [[ -z "$quote" ]]; then printf -v line '%q' "$line"
        elif [[ "$line" == *[\"\'\`\$\\!]* ]]; then continue; fi
        COMPREPLY+=("$line")
    done < <("${COMP_WORDS[0]}" __complete "$flag" -- "${COMP_WORDS[@]:1:COMP_CWORD-1}" "$cur" 2>/dev/null)
}
complete -o default -F _certapi_complete certapi certapi.exe
