# Phase 5C identity service cutover

## Verified backup

The live Phase 5B node is `SRV-LDAP-1` (`e910319d-a339-4fe8-b5c8-cabe9f15856f`)
in project `361faef2-c723-4e5d-926b-b1f211ad9c9e`. The base directory entry UUID is
`e8cbd742-9645-1041-8b5b-45632c297d40`. The live database and GNS3 project bind
mount resolved to the same device and inode.

The Amaterasu backup directory is
`~/.local/share/ag-campus-identity/backups/phase5b.TgNPcC2y`. It contains the
rollback image archive, consistent online `slapcat` export, GNS3 project
definition, node network configuration archive, and SHA-256 manifest. The image
reloaded with ID
`sha256:4cbbd5cca04543089ae2689bff3c4155674217ce7a991724d0b6d1c8949f0f90`.
An isolated `slapadd` restore exported byte-identical LDIF, and a running
rollback container returned the same four DN/UUID pairs over root LDAPI.

## Isolated candidate verification

The regression suite verified a fresh start and a Phase 5B upgrade, with
18 entries, 11 departmental groups and 3 fictional employees. All four
existing DN/UUID pairs survived migration. Restart preserved the 18 UUIDs
and the three password attributes. Image-only rollback opened the migrated
database with Phase 5B and returned to LDAPI-only operation.

An isolated client connected over the Docker test network. TLS 1.2 and 1.3
passed with the internal CA and expected hostname. TLS 1.0 and 1.1 and an
incorrect hostname failed. TCP 389 stayed closed. A bad runtime key stopped
startup before database creation. Root LDAPI administration and employee
authentication passed, including Argon2i v19 with 65536 KiB, three iterations
and parallelism one. The ACL checks covered anonymous access, own and peer
records, password attribute visibility, group access and unauthorized writes.

The campus cutover, routed client checks, resolver behavior after GNS3
container recreation and Linux client enrollment require separate live
verification. Reloading the TLS bundle after a restart requires host Docker
and PKI access. The current server certificate expires on 2027-03-27 UTC.

## Live deployment after explicit approval

Run the commands on Amaterasu using an account with local Docker access and
read access to the private PKI files. Keep the GNS3 project open and operate
only on the identity node. The installed GNS3 Docker compute handler recreates
the backing container when the start command changes. It keeps the node ID
and mounts the project database into the replacement container. Its update
handler does not accept a changed image, so the existing node's tag is advanced
only during the approved cutover.

1. Verify the candidate, rollback image and backup before stopping the node.
   Capture a fresh private checkpoint and use it for the later DN/UUID comparison.

   ```sh
   appliance=infrastructure/ag-campus-identity
   node=GNS3.SRV-LDAP-1.361faef2-c723-4e5d-926b-b1f211ad9c9e
   pki="$HOME/.local/share/ag-campus-pki"
   backup="$HOME/.local/share/ag-campus-identity/backups/phase5b.TgNPcC2y"
   current=ag-campus-identity:0.5.0-dev
   candidate=ag-campus-identity:0.5.0-phase5c
   rollback=ag-campus-identity:0.5.0-phase5b-rollback
   project="$HOME/GNS3/projects/ag_campus_network"
   database="$project/project-files/docker/e910319d-a339-4fe8-b5c8-cabe9f15856f/var/lib/ldap"

   (cd "$backup" && sha256sum -c SHA256SUMS)
   docker image inspect -f '{{.Id}}' "$candidate" "$rollback"
   docker inspect -f '{{.Image}} {{range .Mounts}}{{if eq .Destination "/gns3volumes/var/lib/ldap"}}{{.Source}}{{end}}{{end}}' "$node"
   umask 077
   checkpoint=$(mktemp -d "$(dirname "$backup")/pre-cutover.XXXXXXXX")
   docker exec "$node" slapcat -f /etc/ag-identity/slapd-bootstrap.conf > "$checkpoint/directory.ldif"
   (cd "$checkpoint" && sha256sum directory.ldif > SHA256SUMS)
   ```

2. Stop only `SRV-LDAP-1` in GNS3. Point the node's existing image tag at the
   candidate with `docker tag "$candidate" "$current"`. In the node's GNS3
   configuration, set **Start command** to
   `/usr/local/sbin/start-ldap --require-existing` and apply. Confirm the
   replacement container has the candidate image ID and still binds
   `$database` at `/gns3volumes/var/lib/ldap` using the inspect command above.
   Verify the GNS3 node ID is unchanged. Stop the cutover if either check fails.
3. Start the node and immediately run
   `"$appliance/scripts/load-tls.sh" "$node" "$pki"`. Check `docker logs "$node"`
   for successful LDAPS startup. Verify the address, route, resolver and
   listener state, and compare the base UUID and original DN/UUID pairs.

   ```sh
   docker exec "$node" ip -brief addr
   docker exec "$node" ip route
   docker exec "$node" cat /etc/resolv.conf
   docker exec "$node" ss -ltn
   docker exec "$node" ldapsearch -LLL -Q -Y EXTERNAL -H ldapi:/// \
       -b dc=ag,dc=test '(objectClass=*)' entryUUID > "$checkpoint/post-cutover.ldif"
   comm -23 \
       <(awk '/^dn:/ {dn=$0} /^entryUUID:/ {print dn, $0}' "$checkpoint/directory.ldif" | sort) \
       <(awk '/^dn:/ {dn=$0} /^entryUUID:/ {print dn, $0}' "$checkpoint/post-cutover.ldif" | sort)
   ```

   Run the comparison in Bash. Its output should be empty. The expected
   address is `192.168.100.21/24`, gateway `192.168.100.1`, resolver
   `192.168.100.20`, and only LDAP TCP listener `636`. If resolver
   configuration needs reapplying after recreation, set it on the identity
   container only. The baseline DNS server should resolve `ldap.ag.test` to
   the identity address from a campus client. Treat any discrepancy as a
   cutover blocker and report it before making other infrastructure changes.
4. Set unique passwords over local LDAPI using the interactive prompt. Repeat
   with the DNs for `jellis` and `creed`.

   ```sh
   docker exec -it "$node" ldappasswd -Q -Y EXTERNAL -H ldapi:/// -S \
       'uid=amorgan,ou=People,dc=ag,dc=test'
   ```

5. From an authorized campus client with the CA certificate installed or
   provided at `$client_ca`, verify TLS 1.2 and TLS 1.3, successful
   employee bind, anonymous ACL and unreachability of port 389. Repeat from
   a representative routed department client. Restart only the identity node,
   reload the TLS bundle and repeat the bind and UUID checks.

   ```sh
   openssl s_client -brief -connect ldap.ag.test:636 -servername ldap.ag.test \
       -verify_hostname ldap.ag.test -verify_return_error -CAfile "$client_ca" -tls1_2 </dev/null
   openssl s_client -brief -connect ldap.ag.test:636 -servername ldap.ag.test \
       -verify_hostname ldap.ag.test -verify_return_error -CAfile "$client_ca" -tls1_3 </dev/null
   LDAPTLS_CACERT="$client_ca" LDAPTLS_REQCERT=demand LDAPTLS_REQSAN=demand \
       ldapwhoami -x -H ldaps://ldap.ag.test:636 -D 'uid=amorgan,ou=People,dc=ag,dc=test' -W
   LDAPTLS_CACERT="$client_ca" LDAPTLS_REQCERT=demand LDAPTLS_REQSAN=demand \
       ldapsearch -LLL -x -H ldaps://ldap.ag.test:636 -b dc=ag,dc=test '(objectClass=*)' dn
   nc -vz -w 3 ldap.ag.test 389
   ```

   Anonymous entry searches should return no entries or LDAP result 32 or 50. The
   port 389 probe should fail. Record observed behavior and stop if a security
   or persistence check regresses.

## Rollback

1. Stop only `SRV-LDAP-1` in GNS3. Use the rollback tag verified above, or load
   it from the verified archive with `docker load -i "$backup/rollback-image.tar"`.
   Run `docker tag "$rollback" "$current"`.
2. For an image-only rollback, preserve the current database mount. In GNS3
   clear **Start command** back to its original blank value and apply. Confirm
   the backing container uses the Phase 5B image ID and the original project
   bind mount before starting it. Phase 5B serves the retained data over LDAPI.
3. If recovery requires the pre-cutover directory contents, keep the node
   stopped. Restore into a separate staging directory beside the live bind
   mount. Validate it before moving either directory. Retain any migrated
   database as a separate directory so changes after cutover can be recovered
   later. Perform this restoration **before** clearing the start command so
   GNS3 creates the rollback container against the restored mount.

   ```sh
   (cd "$checkpoint" && sha256sum -c SHA256SUMS)
   staged=$(mktemp -d "$(dirname "$database")/ldap-restore.XXXXXXXX")
   docker run --rm -i --network none --mount "type=bind,src=$staged,dst=/var/lib/ldap" \
       "$rollback" sh -ec '
           umask 077
           install -d -m 0755 -o openldap -g openldap /run/slapd
           slapadd -f /etc/ag-identity/slapd-bootstrap.conf
           chown openldap:openldap /var/lib/ldap/data.mdb /var/lib/ldap/lock.mdb
           printf "%s\n" ag-campus-identity-v0.5.0 > /var/lib/ldap/.initialized
           slapcat -f /etc/ag-identity/slapd-bootstrap.conf
       ' < "$checkpoint/directory.ldif" > "$checkpoint/restore-check.ldif"
   cmp "$checkpoint/directory.ldif" "$checkpoint/restore-check.ldif"
   ```

   After a successful comparison, run
   `mv -T "$database" "$staged.retained" && mv -T "$staged" "$database"`.
   If the second move fails, move `"$staged.retained"` back to `"$database"`
   and stop. Use the verified backup export if the fresh checkpoint is
   unavailable. Keep the campus project definition, node ID and links in place.
4. Start only the identity node. Verify the base entry UUID and original
   DN/UUID pairs over root LDAPI and confirm neither TCP 389 nor 636 is listening.
