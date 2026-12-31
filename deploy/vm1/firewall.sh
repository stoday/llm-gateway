#!/bin/sh
# VM 1 主機規則：A 不得主動外連；只有 B 可連 VM 2 資料介面、中繼資料與 HTTPS 上游。以 root 執行，可重複套用。
set -eu
: "${VM2_PRIVATE_IP:?}"
A=172.30.1.0/24 B=172.30.2.0/24
iptables -N LLMGW 2>/dev/null || iptables -F LLMGW
iptables -C DOCKER-USER -j LLMGW 2>/dev/null || iptables -I DOCKER-USER -j LLMGW
iptables -A LLMGW -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A LLMGW -s "$A" -j DROP
iptables -A LLMGW -s "$B" -d "$VM2_PRIVATE_IP" -p tcp --dport 8443 -j RETURN
iptables -A LLMGW -s "$B" -d "$VM2_PRIVATE_IP" -j DROP
iptables -A LLMGW -s "$B" -d 169.254.169.254 -p tcp --dport 80 -j RETURN
iptables -A LLMGW -s "$B" -d 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16 -j DROP
iptables -A LLMGW -s "$B" -p tcp --dport 443 -j RETURN
iptables -A LLMGW -s "$B" -j DROP
iptables -A LLMGW -j RETURN
