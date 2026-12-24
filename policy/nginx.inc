location = /cube-node/ {
    access_log off;
    client_max_body_size 1m;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
}
location ^~ /cube-sessions/api/ {
    access_log syslog:server=unix:/run/cube-notify.sock,tag=cube cube_marker if=$cube_changed;
    client_max_body_size 64k;
    proxy_set_header Host $host;
    proxy_set_header X-Cube-Client-IP $remote_addr;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
}
location = /cube-sessions {
    absolute_redirect off;
    return 302 /cube-sessions/$is_args$args;
}
location ^~ /cube-sessions/ {
    root /usr/local/share;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" always;
}
location ^~ /static/cube/ {
    alias /usr/local/share/cube-brand/;
    add_header X-Content-Type-Options nosniff always;
    add_header Cache-Control "no-cache" always;
}
location = /cube-toolkit/ {
    allow 192.0.2.229; allow 192.0.2.0/24; deny all;
    access_log off;
    client_max_body_size 8k;
    proxy_set_header Host $host;
    proxy_set_header X-Cube-Client-IP $remote_addr;
    proxy_pass http://unix:/run/cube-policy/admin.sock;
}
