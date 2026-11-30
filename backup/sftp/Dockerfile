# SFTP storage for backup sets (prototype of secondary storage).
# Building downloads two packages from the Alpine repository.
FROM alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

RUN apk add --no-cache openssh-server gpgv \
    && adduser -D -H -s /sbin/nologin backup \
    && echo 'backup:*' | chpasswd -e

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh publish.sh /usr/local/bin/
# Set here and not with COPY --chmod, which the classic Docker builder lacks.
RUN chmod 644 /etc/ssh/sshd_config \
    && chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/publish.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
