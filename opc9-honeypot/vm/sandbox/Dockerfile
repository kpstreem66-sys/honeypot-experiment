FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ttyd bash coreutils procps psmisc util-linux findutils grep sed gawk \
      nano vim-tiny less htop iproute2 net-tools curl wget ca-certificates \
      file tree ncurses-term \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh login.sh /opt/opc9/
RUN chmod 755 /opt/opc9/entrypoint.sh /opt/opc9/login.sh
EXPOSE 7681
ENTRYPOINT ["/opt/opc9/entrypoint.sh"]
