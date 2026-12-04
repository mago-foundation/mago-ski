// Programs the drafted requires.binaries may list (decision known-programs-only, tests/fixtures/draft-stress). The
// command readers find words in command position; only words on this list are drafted, so a word that is not a program
// (a shell function, a DSL keyword, a file name, an option value the reader misread) can never be listed, whatever the
// syntax. Programs not on the list are left to the publisher, as the draft's comment says. Names that are also common
// English words or shell builtins (install, test, time, file, more, top, …) are left out on purpose.
export const KNOWN_PROGRAMS: ReadonlySet<string> = new Set([
  // shells and interpreters
  'sh', 'bash', 'zsh', 'fish', 'ksh', 'dash', 'pwsh', 'powershell', 'cmd', 'node', 'nodejs', 'deno', 'bun', 'python', 'python3', 'python2', 'pypy3', 'ruby', 'perl',
  'php', 'lua', 'luajit', 'Rscript', 'R', 'julia', 'java', 'javac', 'kotlin', 'kotlinc', 'scala', 'groovy', 'dotnet', 'go', 'rustc', 'swift', 'swiftc', 'elixir', 'erl',
  'ghc', 'runghc', 'cabal', 'ocaml', 'opam', 'clojure', 'clj', 'lein', 'racket', 'guile', 'tclsh', 'wish', 'osascript',
  // package managers and build tools
  'npm', 'npx', 'pnpm', 'pnpx', 'yarn', 'corepack', 'pip', 'pip3', 'pipx', 'uv', 'uvx', 'poetry', 'pdm', 'hatch', 'conda', 'mamba', 'micromamba', 'virtualenv',
  'gem', 'bundle', 'bundler', 'rake', 'cargo', 'rustup', 'mvn', 'gradle', 'gradlew', 'ant', 'sbt', 'nuget', 'composer', 'brew', 'apt', 'apt-get', 'dpkg', 'yum',
  'dnf', 'rpm', 'zypper', 'pacman', 'apk', 'snap', 'flatpak', 'nix', 'nix-shell', 'nix-env', 'winget', 'choco', 'scoop', 'msiexec', 'make', 'gmake', 'cmake', 'ninja',
  'meson', 'bazel', 'bazelisk', 'buck', 'pants', 'just', 'mise', 'asdf', 'direnv', 'pre-commit', 'tox', 'nox', 'pytest', 'jest', 'vitest', 'mocha', 'playwright',
  'cypress', 'tsc', 'tsx', 'ts-node', 'esbuild', 'vite', 'webpack', 'rollup', 'parcel', 'turbo', 'nx', 'lerna', 'eslint', 'prettier', 'biome', 'stylelint', 'black', 'ruff',
  'flake8', 'pylint', 'mypy', 'pyright', 'isort', 'shellcheck', 'shfmt', 'gofmt', 'golangci-lint', 'rustfmt', 'clippy-driver', 'swiftlint', 'ktlint', 'rubocop',
  // compilers and native tooling
  'gcc', 'g++', 'cc', 'c++', 'clang', 'clang++', 'ld', 'lld', 'ar', 'nm', 'objdump', 'strip', 'gdb', 'lldb', 'valgrind', 'protoc', 'flatc', 'swig', 'emcc', 'wasm-pack',
  'wasmtime', 'wasmer',
  // version control and forges
  'git', 'gh', 'glab', 'hub', 'git-lfs', 'svn', 'hg', 'fossil', 'jj',
  // network and transfer
  'curl', 'wget', 'aria2c', 'httpie', 'xh', 'ssh', 'scp', 'sftp', 'rsync', 'ftp', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'dig', 'nslookup', 'ping',
  'traceroute', 'mtr', 'nmap', 'openssl', 'gpg', 'gpg2', 'ssh-keygen', 'ssh-add', 'ssh-agent', 'certbot', 'mkcert', 'ngrok', 'cloudflared', 'tailscale', 'wg',
  // containers, cloud and infrastructure
  'docker', 'docker-compose', 'podman', 'buildah', 'skopeo', 'nerdctl', 'kubectl', 'kubectx', 'kubens', 'k9s', 'helm', 'kustomize', 'kind', 'minikube', 'k3d', 'oc',
  'terraform', 'tofu', 'terragrunt', 'pulumi', 'packer', 'vagrant', 'ansible', 'ansible-playbook', 'aws', 'sam', 'cdk', 'gcloud', 'gsutil', 'bq', 'az', 'azd', 'doctl',
  'flyctl', 'fly', 'vercel', 'netlify', 'wrangler', 'heroku', 'firebase', 'supabase', 'railway', 'stripe', 'vault', 'consul', 'nomad',
  // data, text and files
  'jq', 'yq', 'gojq', 'jaq', 'xq', 'csvkit', 'csvlook', 'mlr', 'xsv', 'qsv', 'sqlite3', 'psql', 'pg_dump', 'pg_restore', 'createdb', 'mysql', 'mysqldump', 'mariadb',
  'mongosh', 'mongodump', 'redis-cli', 'duckdb', 'clickhouse', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'sed', 'awk', 'gawk', 'perl', 'fd', 'fzf', 'bat', 'eza', 'exa',
  'tree', 'diff', 'patch', 'cmp', 'comm', 'sort', 'uniq', 'wc', 'cut', 'tr', 'tee', 'head', 'tail', 'cat', 'tac', 'nl', 'fold', 'fmt', 'column', 'expand', 'iconv', 'base64',
  'xxd', 'hexdump', 'od', 'strings', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum', 'shasum', 'b2sum', 'cksum', 'tar', 'gzip', 'gunzip', 'zcat', 'bzip2', 'xz', 'zstd',
  'zip', 'unzip', '7z', '7za', 'rar', 'unrar', 'ls', 'cp', 'mv', 'rm', 'mkdir', 'rmdir', 'ln', 'chmod', 'chown', 'chgrp', 'stat', 'du', 'df', 'realpath', 'readlink',
  'basename', 'dirname', 'mktemp', 'find', 'xargs', 'locate', 'which', 'whereis', 'whoami', 'hostname', 'uname', 'env', 'printenv', 'id', 'groups', 'sudo', 'doas',
  'su', 'runuser', 'nohup', 'nice', 'ionice', 'timeout', 'watch', 'flock', 'setsid', 'stdbuf', 'parallel', 'strace', 'ltrace', 'lsof', 'ps', 'pgrep', 'pkill', 'killall',
  'htop', 'uptime', 'free', 'vmstat', 'iostat', 'systemctl', 'journalctl', 'launchctl', 'crontab', 'open', 'xdg-open', 'pbcopy', 'pbpaste', 'xclip', 'xsel', 'wl-copy',
  'notify-send', 'osascript', 'defaults', 'plutil', 'mdfind', 'sips', 'tmux', 'screen', 'vim', 'nvim', 'nano', 'emacs', 'code', 'cursor', 'subl',
  // media and documents
  'ffmpeg', 'ffprobe', 'magick', 'convert', 'identify', 'mogrify', 'gs', 'pdftotext', 'pdfinfo', 'pdftoppm', 'qpdf', 'mutool', 'pandoc', 'latexmk', 'pdflatex',
  'xelatex', 'lualatex', 'tectonic', 'typst', 'asciidoctor', 'hugo', 'jekyll', 'mkdocs', 'sphinx-build', 'doxygen', 'mmdc', 'plantuml', 'yt-dlp', 'youtube-dl',
  'exiftool', 'optipng', 'pngquant', 'cwebp', 'svgo', 'tesseract', 'sox', 'lame', 'whisper', 'libreoffice', 'soffice',
  // AI and agent tools often named in Skills
  'claude', 'codex', 'gemini', 'ollama', 'llm', 'aider', 'mago-ski',
]);
