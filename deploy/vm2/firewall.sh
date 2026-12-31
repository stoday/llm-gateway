#!/bin/sh
# VM 2 主機規則：只有 VM 1 可連 C 的 8443，只有管理網段可連 F。以 root 執行，可重複套用。
set -eu
: "${VM1_PRIVATE_IP:?}" "${MGMT_CIDR:?}"
iptables -N LLMGW 2>/dev/null || iptables -F LLMGW
iptables -C DOCKER-USER -j LLMGW 2>/dev/null || iptables -I DOCKER-USER -j LLMGW
iptables -A LLMGW -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A LLMGW -d 172.31.1.0/24 -s "$VM1_PRIVATE_IP" -p tcp --dport 8443 -j RETURN
iptables -A LLMGW -d 172.31.1.0/24 -j DROP
iptables -A LLMGW -d 172.31.2.0/24 -s "$MGMT_CIDR" -p tcp --dport 8443 -j RETURN
iptables -A LLMGW -d 172.31.2.0/24 -j DROP
# F 需連企業 SSO 的 token 端點；C 不外連
iptables -A LLMGW -s 172.31.2.0/24 -p tcp --dport 443 -j RETURN
iptables -A LLMGW -s 172.31.2.0/24 -j DROP
iptables -A LLMGW -s 172.31.1.0/24 -j DROP
for net in 172.31.3.0/24 172.31.4.0/24; do
  # 共用的 VM 預設身分一律封鎖；D、E 須使用各自的權杖端點
  iptables -A LLMGW -s "$net" -d 169.254.169.254 -j DROP
  iptables -A LLMGW -s "$net" -p tcp --dport 443 -j RETURN
  iptables -A LLMGW -s "$net" -j DROP
done
iptables -A LLMGW -j RETURN
