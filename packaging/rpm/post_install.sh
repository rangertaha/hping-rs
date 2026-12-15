# Let users send without root: the raw and packet sockets need CAP_NET_RAW.
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw+ep /usr/bin/hping-rs || :
fi
