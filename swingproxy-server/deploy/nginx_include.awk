# Adds `include snippets/swingproxy.conf;` to the nginx server block that
# has `server_name <dom>` and listens on 443. Prints the whole file.
# Exit 0 = inserted, 2 = already there, 3 = no matching block.
#   awk -v dom=vpn.example.com -f nginx_include.awk site.conf > new.conf

function flush(   i) {
    for (i = 1; i <= n; i++) print buf[i]
    n = 0
}

BEGIN { depth = 0; inserver = 0; n = 0; done = 0; already = 0 }

{
    code = $0
    sub(/#.*/, "", code)
    if (!inserver && code ~ /^[ \t]*server[ \t]*\{/) {
        inserver = 1; sdepth = depth; hasname = 0; has443 = 0; hasinc = 0; n = 0
    }
    if (inserver) {
        buf[++n] = $0
        if (code ~ /^[ \t]*server_name[ \t]/) {
            line = code
            sub(/^[ \t]*server_name[ \t]+/, "", line)
            sub(/;.*/, "", line)
            k = split(line, names, /[ \t]+/)
            for (i = 1; i <= k; i++) if (names[i] == dom) hasname = 1
        }
        if (code ~ /^[ \t]*listen[ \t]+[^;]*443/) has443 = 1
        if (code ~ /include[ \t]+[^;]*snippets\/swingproxy\.conf/) hasinc = 1
    }
    tmp = code
    depth += gsub(/\{/, "", tmp)
    tmp = code
    depth -= gsub(/\}/, "", tmp)
    if (inserver && depth == sdepth) {
        inserver = 0
        if (hasname && has443 && !done) {
            if (hasinc) {
                already = 1
            } else {
                last = buf[n]; n--
                flush()
                print "    include snippets/swingproxy.conf;  # SwingProxy"
                print last
                done = 1
                next
            }
        }
        flush()
        next
    }
    if (!inserver) print $0
}

END {
    if (inserver) flush()
    if (done) exit 0
    if (already) exit 2
    exit 3
}
