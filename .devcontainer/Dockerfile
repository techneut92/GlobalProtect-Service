FROM ubuntu:26.04

ARG USERNAME=vscode
ARG USER_UID=1000
ARG USER_GID=$USER_UID

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    DEBIAN_FRONTEND=noninteractive

# Install all system dependencies in a single layer and clean up apt cache
RUN set -eux; \
  apt-get update; \
  apt-get install -y --no-install-recommends \
    # Common utilities
    sudo \
    ca-certificates \
    curl \
    gnupg \
    git \
    less \
    wget \
    file \
    software-properties-common \
    # To build the workspace
    build-essential \
    pkg-config \
    libssl-dev; \
  # Clean up apt cache to reduce image size
  apt-get clean; \
  rm -rf /var/lib/apt/lists/*

# Create a non-root user
RUN set -eux; \
  groupadd --gid $USER_GID $USERNAME; \
  useradd --uid $USER_UID --gid $USER_GID -m $USERNAME; \
  echo $USERNAME ALL=\(root\) NOPASSWD:ALL > /etc/sudoers.d/$USERNAME; \
  chmod 0440 /etc/sudoers.d/$USERNAME

# Install rustup. The first call of cargo in the checkout installs the toolchain
# of rust-toolchain.toml.
RUN set -eux; \
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none --profile minimal; \
  chown -R $USERNAME:$USERNAME $RUSTUP_HOME $CARGO_HOME; \
  rustup --version

# Install Node.js and global npm packages
RUN set -eux; \
  curl -fsSL https://deb.nodesource.com/setup_26.x | bash -; \
  apt-get install -y --no-install-recommends nodejs; \
  npm install -g diff-so-fancy; \
  # Clean up apt cache
  apt-get clean; \
  rm -rf /var/lib/apt/lists/*

USER $USERNAME

# Install Oh My Zsh
RUN sh -c "$(wget -O- https://github.com/deluan/zsh-in-docker/releases/download/v1.2.1/zsh-in-docker.sh)" -- \
    -t https://github.com/denysdovhan/spaceship-prompt \
    -a 'SPACESHIP_PROMPT_ADD_NEWLINE="false"' \
    -a 'SPACESHIP_PROMPT_SEPARATE_LINE="false"' \
    -p git \
    -p https://github.com/zsh-users/zsh-autosuggestions \
    -p https://github.com/zsh-users/zsh-completions; \
    # Change the default shell
    sudo chsh -s /bin/zsh $USERNAME; \
    # Change the XTERM to xterm-256color
    sed -i 's/TERM=xterm/TERM=xterm-256color/g' $HOME/.zshrc;
