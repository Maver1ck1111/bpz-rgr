# Hardened Dockerfile for OWASP WebGoat (Variant 3: Serialization & XXE Remediation)
FROM docker.io/eclipse-temurin:23-jdk-noble

LABEL name="WebGoat Hardened (Variant 3 Audit)"
LABEL maintainer="Daniil Borysov (IP-35)"

RUN \
  useradd -ms /bin/bash webgoat && \
  chgrp -R 0 /home/webgoat && \
  chmod -R g=u /home/webgoat

USER webgoat

COPY --chown=webgoat target/webgoat-*.jar /home/webgoat/webgoat.jar

EXPOSE 8080
EXPOSE 9090

ENV TZ=Europe/Kyiv

WORKDIR /home/webgoat

# Removed unnecessary --add-opens reflection flags previously required by XStream 1.4.5
ENTRYPOINT [ "java", \
   "-Duser.home=/home/webgoat", \
   "-Dfile.encoding=UTF-8", \
   "-Drunning.in.docker=true", \
   "-jar", "webgoat.jar", "--server.address", "0.0.0.0" ]

# Native bash /dev/tcp health probe (works without curl in temurin-noble image)
HEALTHCHECK --interval=10s --timeout=5s --start-period=25s --retries=3 \
  CMD bash -c "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /WebGoat/actuator/health HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3 && grep -q '\"status\":\"UP\"' <&3" || exit 1
