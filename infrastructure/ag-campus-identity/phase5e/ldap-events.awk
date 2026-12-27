# The input is transient. Emit only typed allowlisted metadata, never log lines.
function emit(kind, conn, op, name, value,    timestamp) {
    timestamp = strftime("%Y-%m-%dT%H:%M:%SZ")
    if (++count == 20001)
        printf "%s\t%s\tlimit\t-\t-\t-\t-\n", timestamp, generation
    if (count <= 20000)
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", timestamp, generation, kind, conn, op, name, value
    fflush()
}
BEGIN { emit("start", "-", "-", "-", "-") }

# Exclude non-operation lines and anything embedded in their payload.
!sub(/^[0-9a-f]+\.[0-9a-f]+ 0x[0-9a-f]+ /, "") { next }

match($0, /^conn=[0-9]+ fd=[0-9]+ ACCEPT from IP=[0-9a-fA-F.:[\]]+:[0-9]+([ )]|$)/) {
    split(substr($0, RSTART, RLENGTH), fields, " ")
    conn = substr(fields[1], 6)
    peer = substr(fields[5], 4)
    sub(/[ )]$/, "", peer)
    emit("accept", conn, "-", "-", peer)
    next
}

match($0, /^conn=[0-9]+ op=[0-9]+ BIND dn="[^"]*" method=[0-9]+/) {
    row = substr($0, RSTART, RLENGTH)
    conn = row
    sub(/^conn=/, "", conn)
    sub(/ .*/, "", conn)
    op = row
    sub(/^.* op=/, "", op)
    sub(/ .*/, "", op)
    name = row
    sub(/^.* BIND dn="/, "", name)
    sub(/" method=.*$/, "", name)
    name = tolower(name)
    method = row
    sub(/^.* method=/, "", method)
    if (name ~ /^uid=[a-z][a-z0-9_.-]*,ou=people,dc=ag,dc=test$/ && length(name) <= 63) {
        sub(/^uid=/, "", name)
        sub(/,.*/, "", name)
        emit("bind", conn, op, name, method)
    } else if (name == "cn=linux-nss,ou=services,dc=ag,dc=test") {
        emit("bind_service", conn, op, "linux-nss", method)
    } else {
        emit("bind", conn, op, "-", method)
    }
    next
}

match($0, /^conn=[0-9]+ op=[0-9]+ RESULT tag=97 err=[0-9]+/) {
    split(substr($0, RSTART, RLENGTH), fields, " ")
    emit("result", substr(fields[1],6), substr(fields[2],4), "-", substr(fields[5],5))
    next
}

match($0, /^conn=[0-9]+ fd=[0-9]+ closed/) {
    split(substr($0, RSTART, RLENGTH), fields, " ")
    emit("close", substr(fields[1],6), "-", "-", "-")
}
