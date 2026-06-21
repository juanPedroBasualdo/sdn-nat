from pox.core import core                       # Main POX object
import pox.openflow.libopenflow_01 as of        # OpenFlow 1.0 library
from pox.lib.addresses import EthAddr, IPAddr   # Address types
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.packet.ipv4 import ipv4
import time

log = core.getLogger()
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


PRIVATE_SUBNET = IPAddr("192.168.1.0")      # Red interna
PRIVATE_MASK = 24                           # Máscara de la red interna
PRIVATE_IP = IPAddr("192.168.1.254")        # IP del router en la red privada
PUBLIC_IP = IPAddr("200.0.0.254")           # IP del router en la red pública
PUBLIC_MAC = EthAddr("00:00:00:aa:aa:aa")   # MAC del router hacia la red pública
PRIVATE_MAC = EthAddr("00:00:00:bb:bb:bb")  # MAC del router hacia la red privada
PUBLIC_PORT = 1                             # Puerto del switch conectado a la red pública


class ARPTable:
    """Dynamic ARP table with timeout"""
    def __init__(self, timeout=60):
        self.entries = {}  # IP -> (MAC, timestamp)
        self.timeout = timeout
    
    def update(self, ip, mac):
        """Add or update an ARP entry"""
        self.entries[ip] = (mac, time.time())
        log_color(CYAN, f"Nueva entrada en la tabla ARP: {ip} -> {mac}")
    
    def lookup(self, ip):
        """Look up a MAC address for an IP. Returns None if not found or expired."""
        if ip in self.entries:
            mac, timestamp = self.entries[ip]
            if time.time() - timestamp < self.timeout:
                return mac
            else:
                del self.entries[ip]
        return None
    
    def is_known(self, ip):
        """Check if IP is in the table and not expired"""
        return self.lookup(ip) is not None

class NATTable:
    """Dynamic and ephemeral translation table."""
    def __init__(self, life_time=120):
        self.entries = {} # Public port -> (Private IP, Private port, Protocol, life time)
        self.life_time = life_time

    def update(self, pub_port, priv_ip, priv_port, protocol):
        """Store private ip and port to make a translation"""
        self.entries[pub_port] = (priv_ip, priv_port, protocol, self.life_time)
        log_color(CYAN, f"Nueva IP privada en tabla de traducciones TCP/UDP: {priv_ip}:{priv_port} -> {PUBLIC_IP}:{pub_port}")

    def lookup(self, pub_port):
        """Look up a public port to make a translation. Return None if not found"""
        if pub_port in self.entries:
            priv_ip, priv_port, protocol, life_time = self.entries[pub_port]
            if time.time() - life_time < self.life_time:
                return priv_ip, priv_port, protocol
            else:
                del self.entries[pub_port]
        return None

    def exists(self, private_ip):
        """Checks if Private IP exists in traslation table"""
        for key, values in self.entries.items():
            priv_ip = values[0]
            if priv_ip == private_ip:
                return True
        return False

    def is_translatable(self, pub_port):
        """Check if Public port exists in translation table"""
        return self.lookup(pub_port) is not None

class ICMPTable:
    """Dynamic and ephemeral translation table, for ICMP"""
    def __init__(self, life_time=120):
        self.entries = {} # ICMP ID -> (Private IP, life time)
        self.life_time = life_time

    def update(self, id_icmp, priv_ip):
        """Store private ip and port to make a translation"""
        self.entries[id_icmp] = (priv_ip, self.life_time)
        log_color(CYAN, f"Nueva IP privada en tabla de traducciones ICMP: {priv_ip} -> {PUBLIC_IP}")

    def lookup(self, id_icmp):
        """Look up a public port to make a translation. Return None if not found"""
        if id_icmp in self.entries:
            priv_ip, life_time = self.entries[id_icmp]
            if time.time() - life_time < self.life_time:
                return priv_ip
            else:
                del self.entries[id_icmp]
        return None

    def is_translatable(self, id_icmp):
        """Check if Public port exists in translation table"""
        return self.lookup(id_icmp) is not None


class ProtoRouter(object):
    def __init__(self, connection):
        self.connection = connection
        connection.addListeners(self)

        # NAT Stuff
        self.MIN_PORT = 10000
        self.MAX_PORT = 65000
        self.current_port = self.MIN_PORT
        self.nat_table = NATTable()
        self.icmp_table = ICMPTable()

        # ARP Stuff
        self.arp_table = ARPTable(timeout=60)
        self.pending_packets = {}
        self.arp_requests = {}

    def get_free_port(self):
        """Finds and returns free ports for NAT Translation"""
        start_port = self.current_port
    
        while True:
            port_to_try = self.current_port
        
            self.current_port += 1
            if self.current_port > self.MAX_PORT:
                self.current_port = self.MIN_PORT  
            
            if port_to_try not in self.nat_table.entries:
                return port_to_try
            
            if self.current_port == start_port:
                log_color(RED, "ERROR NAT: No hay puertos disponibles")
                return None

    def _handle_PacketIn(self, event):
        if not event.parsed.parsed:
            log.warning("[DROP] PacketIn con trama no reconocida. POX no pudo decodificar el paquete.")
            return
        print(f"tipos: arp {ethernet.ARP_TYPE} ip: {ethernet.IP_TYPE}")
        print(f"recibido PacketIn: tipo {event.parsed.type}")
        
        if event.parsed.type == ethernet.ARP_TYPE:
            self.handle_arp(event)

        if event.parsed.type == ethernet.IP_TYPE:
            self.handle_ip(event)
        else:
            log_color(YELLOW, f"Paquete ignorado: protocolo distinto de IPv4 o ARP. (tipo: {event.parsed.type})")

    def handle_ip(self, event):
        """Handle IPv4 packets"""
        packet = event.parsed
        ip_pkt = packet.payload
        in_port = event.port
        payload_protocol = ip_pkt.protocol
        table = None

        log_color(YELLOW, f"RECIBIDO: {ip_pkt.srcip} -> {ip_pkt.dstip} | MAC: {packet.src} -> {packet.dst} | In Port: {in_port}")
        
        # Check if source is from private network (outbound: private -> public)
        if ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
            log_color(GREEN, f"MATCH: {ip_pkt.dstip} es público -> enrutando a público")

            if payload_protocol == ipv4.ICMP_PROTOCOL:
                icmp_pkt = ip_pkt.payload
                id_icmp = icmp_pkt.payload.id
                if not self.icmp_table.is_translatable(id_icmp):
                    self.icmp_table.update(id_icmp, ip_pkt.srcip)
            elif payload_protocol == ipv4.TCP_PROTOCOL or payload_protocol == ipv4.UDP_PROTOCOL:
                tp_pkt = ip_pkt.payload
                src_port = tp_pkt.srcport
                if not self.nat_table.exists(ip_pkt.srcip):
                    self.nat_table.update(self.get_free_port(), ip_pkt.srcip, src_port, payload_protocol) 
                    # ANCHOR: [DONE] guardar direcciones en tabla NAT

            dst_ip = ip_pkt.dstip
            dst_mac = self.arp_table.lookup(dst_ip)

            if dst_mac is None:
                log_color(RED, f"ARP: MAC desconocida para {dst_ip}. Enviando solicitud ARP...")
                if dst_ip not in self.pending_packets:
                    self.pending_packets[dst_ip] = []
                self.pending_packets[dst_ip].append((event, packet, in_port))
                self.send_arp_request(dst_ip, PUBLIC_MAC, PUBLIC_IP, PUBLIC_PORT)
                return
            
            self.install_outbound_flow(event, packet, ip_pkt, in_port, dst_mac)
        
  
        elif ip_pkt.dstip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
            log_color(GREEN, f"MATCH: {ip_pkt.dstip} es privado -> enrutando desde público")
            dst_ip = ip_pkt.dstip
            dst_mac = self.arp_table.lookup(dst_ip)

            if dst_mac is None:
                log_color(RED, f"ARP: MAC desconocida para {dst_ip}. Enviando solicitud ARP...")
                if dst_ip not in self.pending_packets:
                    self.pending_packets[dst_ip] = []
                self.pending_packets[dst_ip].append((event, packet, in_port))
                self.send_arp_request(dst_ip, PRIVATE_MAC, PRIVATE_IP, of.OFPP_FLOOD)
                return
            
            self.install_inbound_flow(event, packet, ip_pkt, in_port, dst_mac)
    
        else:
            log_color(RED, f"NO MATCH: {ip_pkt.srcip} no pertenece a {PRIVATE_SUBNET}/{PRIVATE_MASK}")

    def install_outbound_flow(self, event, packet, ip_pkt, in_port, dst_mac):
        """Install flows and forward outbound packet (private -> public)"""
        log_color(GREEN, f"Instalando flujo saliente: {PUBLIC_IP} -> {ip_pkt.dstip}")
        
        # Instalar Flujo Saliente
        fm = of.ofp_flow_mod()
        fm.idle_timeout = 10
        # Filtro (Saliente)
        fm.match.nw_src = ip_pkt.srcip
        fm.match.nw_dst = ip_pkt.dstip
        fm.match.dl_type = 0x800
        fm.match.in_port = in_port
        
        # Acción (Saliente)
        fm.actions.append(of.ofp_action_dl_addr.set_src(PUBLIC_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
        self.connection.send(fm)
        
        # Instalar Flujo Entrante (para respuesta)
        fm_back = of.ofp_flow_mod()
        fm_back.idle_timeout = 10
        # Filtro (Entrante)
        fm_back.match.nw_src = ip_pkt.dstip
        fm_back.match.nw_dst = ip_pkt.srcip
        fm_back.match.dl_type = 0x800
        fm_back.match.in_port = PUBLIC_PORT
        
        src_mac = self.arp_table.lookup(ip_pkt.srcip)
        if src_mac is None:
            log_color(RED, f"WARNING: no encuentro MAC para {ip_pkt.srcip}")
            src_mac = packet.src  # Fallback to current packet's source MAC
        
        # Acción (Entrante)
        fm_back.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
        fm_back.actions.append(of.ofp_action_dl_addr.set_dst(src_mac))
        fm_back.actions.append(of.ofp_action_output(port=in_port))
        self.connection.send(fm_back)
        
        # Reenviar paquete actual con MACs actualizadas
        packet.src = PUBLIC_MAC
        packet.dst = dst_mac
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
        self.connection.send(msg)
        
        log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} -> {ip_pkt.dstip} | {PUBLIC_MAC} -> {dst_mac} | Out: {PUBLIC_PORT}")
    
    def install_inbound_flow(self, event, packet, ip_pkt, in_port, dst_mac):
        """Install inbound flow (public -> private)"""
        log_color(GREEN, f"Instalando flujo entrante: {PRIVATE_IP} -> {ip_pkt.dstip}")
        
 
        fm = of.ofp_flow_mod()
        fm.idle_timeout = 10
        fm.match.nw_src = ip_pkt.srcip
        fm.match.nw_dst = ip_pkt.dstip
        fm.match.dl_type = 0x0800  # IPv4
        fm.match.in_port = in_port  
        
        fm.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))  
        self.connection.send(fm)
        
   
        packet.src = PRIVATE_MAC
        packet.dst = dst_mac
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        self.connection.send(msg)
        
        log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} -> {ip_pkt.dstip} | {PRIVATE_MAC} -> {dst_mac}")

    def handle_arp(self, event):
        packet = event.parsed
        arp_pkt = packet.payload
        in_port = event.port
        
        log_color(CYAN, f"ARP: {arp_pkt.opcode} | {arp_pkt.protosrc} -> {arp_pkt.protodst}")
        
        if arp_pkt.protosrc != IPAddr("0.0.0.0"):
            if not self.arp_table.lookup(arp_pkt.protosrc):
                self.arp_table.update(arp_pkt.protosrc, arp_pkt.hwsrc)
            else:
                log_color(CYAN, f"ARP: {arp_pkt.protosrc} ya estaba en la tabla ARP")
        
        if arp_pkt.opcode == arp.REQUEST:
            target_ip = arp_pkt.protodst
            
            if target_ip == PRIVATE_IP:
                self.send_arp_reply(arp_pkt.hwsrc, arp_pkt.protosrc, PRIVATE_MAC, PRIVATE_IP, in_port)
                return
            elif target_ip == PUBLIC_IP:
                self.send_arp_reply(arp_pkt.hwsrc, arp_pkt.protosrc, PUBLIC_MAC, PUBLIC_IP, in_port)
                return
        
        elif arp_pkt.opcode == arp.REPLY:
            target_ip = arp_pkt.protosrc
            target_mac = arp_pkt.hwsrc
            self.arp_table.update(target_ip, target_mac)
            
            if target_ip in self.pending_packets:
                log_color(GREEN, f"ARP Reply procesada: {target_ip} -> {target_mac}. enviando paquetes pendientes...")
                for pending_event, pending_packet, pending_port in self.pending_packets[target_ip]:
                    self.handle_ip(pending_event)
                del self.pending_packets[target_ip]
    
    def send_arp_reply(self, target_mac, target_ip, src_mac, src_ip, out_port):
        
        arp_reply = arp()
        arp_reply.hwtype = arp.HW_TYPE_ETHERNET
        arp_reply.prototype = arp.PROTO_TYPE_IP
        arp_reply.hwlen = 6
        arp_reply.protolen = 4
        arp_reply.opcode = arp.REPLY
        arp_reply.hwdst = target_mac
        arp_reply.protodst = target_ip
        arp_reply.hwsrc = src_mac
        arp_reply.protosrc = src_ip
        
        eth = ethernet()
        eth.src = src_mac
        eth.dst = target_mac
        eth.type = ethernet.ARP_TYPE
        eth.payload = arp_reply
        
        msg = of.ofp_packet_out()
        msg.data = eth.pack()
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        self.connection.send(msg)
        log_color(GREEN, f"ARP Reply: {src_ip} ({src_mac}) -> {target_ip} ({target_mac})")
    
    def send_arp_request(self, target_ip, src_mac, src_ip, out_port):

        if target_ip in self.arp_requests:
            if time.time() - self.arp_requests[target_ip] < 2:
                return
        
        self.arp_requests[target_ip] = time.time()
        
        arp_request = arp()
        arp_request.hwtype = arp.HW_TYPE_ETHERNET
        arp_request.prototype = arp.PROTO_TYPE_IP
        arp_request.hwlen = 6
        arp_request.protolen = 4
        arp_request.opcode = arp.REQUEST
        arp_request.hwdst = EthAddr("ff:ff:ff:ff:ff:ff")  # Broadcast
        arp_request.protodst = target_ip
        arp_request.hwsrc = src_mac
        arp_request.protosrc = src_ip
        
        eth = ethernet()
        eth.src = src_mac
        eth.dst = EthAddr("ff:ff:ff:ff:ff:ff")  # Broadcast
        eth.type = ethernet.ARP_TYPE
        eth.payload = arp_request
        
        msg = of.ofp_packet_out()
        msg.data = eth.pack()
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        self.connection.send(msg)
        log_color(CYAN, f"ARP Request: buscando {target_ip} (para {src_ip})")

def launch():

    def start_switch(event):
        log_color(YELLOW, f"Iniciando ProtoRouter para Switch {event.connection.dpid}")
        ProtoRouter(event.connection)

    core.openflow.addListenerByName("ConnectionUp", start_switch)
