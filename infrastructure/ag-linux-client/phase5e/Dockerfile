FROM ag-linux-client:0.5.0-phase5d-rollback
LABEL org.opencontainers.image.version="0.5.0-phase5e-evidence"
COPY phase5e/login.pam /etc/pam.d/login
COPY phase5e/pam-event phase5e/start-evidence-client /usr/local/sbin/
RUN chmod 0755 /usr/local/sbin/pam-event /usr/local/sbin/start-evidence-client
CMD ["/usr/local/sbin/start-evidence-client"]
