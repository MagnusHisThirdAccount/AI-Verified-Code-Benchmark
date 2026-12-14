export PATH="$HOME/tools/gnatprove-install/gnatprove_16.1.0_82528bef/bin:$HOME/tools/gnatprove-install/bin:$HOME/tools/alire/bin:$PATH"

# Secrets (OpenRouter-Key etc.) separat laden, falls vorhanden
_script_dir="$(cd "$(dirname "$BASH_SOURCE")" && pwd)" 2>/dev/null
[ -f "$PWD/secrets.sh" ] && . "$PWD/secrets.sh"
unset _script_dir
