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
PUBLIC_MAC = EthAddr("00:00:00:aa:aa:cc")   # MAC del router hacia la red pública
PRIVATE_MAC = EthAddr("00:00:00:bb:bb:ab")  # MAC del router hacia la red privada
PUBLIC_PORT = 1                             # Puerto del switch conectado a la red pública

ARP_TIMEOUT = 60                            # Segundos antes de expirar una entrada ARP
NAT_LIFE_TIME = 300                         # Segundos antes de expirar una traducción NAT (TCP/UDP)
ICMP_LIFE_TIME = 120                        # Segundos antes de expirar una traducción ICMP
PAT_PORT_MIN = 10000                        # Primer puerto público asignable por PAT
PAT_PORT_MAX = 65000                        # Último puerto público asignable por PAT
FLOW_IDLE_TIMEOUT = 10                      # Segundos de inactividad antes de que el switch borre un flow
ARP_REQUEST_COOLDOWN = 2                    # Segundos mínimos entre solicitudes ARP repetidas para el mismo IP


class ARPTable:
    """Dynamic ARP table with timeout"""
    def __init__(self, timeout=ARP_TIMEOUT):
        self.entries = {}  # IP -> (MAC, switch_port, timestamp)
        self.timeout = timeout

    def update(self, ip, mac, port):
        """Add or update an ARP entry"""
        self.entries[ip] = (mac, port, time.time())
        log_color(CYAN, f"Nueva entrada en la tabla ARP: {ip} -> {mac} (puerto {port})")

    def lookup(self, ip):
        """Look up a MAC address for an IP. Returns None if not found or expired."""
        entry = self.lookup_with_port(ip)
        return entry[0] if entry is not None else None

    def lookup_with_port(self, ip):
        """Look up (MAC, switch_port) for an IP. Returns None if not found or expired."""
        if ip in self.entries:
            mac, port, timestamp = self.entries[ip]
            if time.time() - timestamp < self.timeout:
                return mac, port
            else:
                del self.entries[ip]
        return None

    def is_known(self, ip):
        """Check if IP is in the table and not expired"""
        return self.lookup(ip) is not None

class NATTable:
    """Dynamic PAT translation table (state of the active connections).

    Indexes each connection in both directions so traffic can be translated
    back and forth, distinguishing connections by protocol:
      - Outbound: (protocol, private IP, private port) -> public port
      - Inbound:  (protocol, public port)              -> (private IP, private port)
    """
    def __init__(self, life_time=NAT_LIFE_TIME):
        self.outbound = {}  # (protocol, priv_ip, priv_port) -> (pub_port, timestamp)
        self.inbound = {}   # (protocol, pub_port) -> (priv_ip, priv_port, timestamp)
        self.life_time = life_time
        self.refcount = {}  # (protocol, priv_ip, priv_port) -> cantidad de flows OpenFlow activos

    def add(self, protocol, priv_ip, priv_port, pub_port):
        """Register a connection in both directions"""
        self._touch(protocol, priv_ip, priv_port, pub_port)
        log_color(CYAN, f"Nueva traducción NAT: {priv_ip}:{priv_port} <-> {PUBLIC_IP}:{pub_port} (proto {protocol})")

    def lookup_outbound(self, protocol, priv_ip, priv_port):
        """(protocol, priv_ip, priv_port) -> public port. None if missing/expired."""
        entry = self.outbound.get((protocol, priv_ip, priv_port))
        if entry is None:
            return None
        pub_port, timestamp = entry
        if time.time() - timestamp < self.life_time:
            self._touch(protocol, priv_ip, priv_port, pub_port)
            return pub_port
        self._remove(protocol, priv_ip, priv_port, pub_port)
        return None

    def lookup_inbound(self, protocol, pub_port):
        """(protocol, pub_port) -> (priv_ip, priv_port). None if missing/expired."""
        entry = self.inbound.get((protocol, pub_port))
        if entry is None:
            return None
        priv_ip, priv_port, timestamp = entry
        if time.time() - timestamp < self.life_time:
            self._touch(protocol, priv_ip, priv_port, pub_port)
            return priv_ip, priv_port
        self._remove(protocol, priv_ip, priv_port, pub_port)
        return None

    def port_in_use(self, protocol, pub_port):
        """Check if a public port is already assigned for this protocol"""
        return self.lookup_inbound(protocol, pub_port) is not None

    def peek_priv(self, protocol, pub_port):
        """Lookup crudo (sin tocar timestamp ni expirar) para identificar un mapeo
        a partir del puerto público. Lo usa _handle_FlowRemoved."""
        entry = self.inbound.get((protocol, pub_port))
        if entry is None:
            return None
        priv_ip, priv_port, _ = entry
        return priv_ip, priv_port

    def mark_flows_installed(self, protocol, priv_ip, priv_port, count=1):
        """Registra que 'count' flows OpenFlow nuevos dependen de este mapeo"""
        key = (protocol, priv_ip, priv_port)
        self.refcount[key] = self.refcount.get(key, 0) + count

    def release_flow(self, protocol, priv_ip, priv_port):
        """Llamado desde _handle_FlowRemoved cuando uno de esos flows expira.
        Libera el puerto público para reuso recién cuando ningún flow lo usa más."""
        key = (protocol, priv_ip, priv_port)
        if key not in self.refcount:
            return
        self.refcount[key] -= 1
        if self.refcount[key] <= 0:
            pub_port, _ = self.outbound.get(key, (None, None))
            self._remove(protocol, priv_ip, priv_port, pub_port)
            self.refcount.pop(key, None)

    def _touch(self, protocol, priv_ip, priv_port, pub_port):
        """Create/refresh both directions of a connection with the current time"""
        now = time.time()
        self.outbound[(protocol, priv_ip, priv_port)] = (pub_port, now)
        self.inbound[(protocol, pub_port)] = (priv_ip, priv_port, now)

    def _remove(self, protocol, priv_ip, priv_port, pub_port):
        """Free a connection's entries (expired) to allow port reuse"""
        self.outbound.pop((protocol, priv_ip, priv_port), None)
        self.inbound.pop((protocol, pub_port), None)
        log_color(YELLOW, f"Traducción NAT liberada: {priv_ip}:{priv_port} <-> {PUBLIC_IP}:{pub_port}")

class ICMPTable:
    """Dynamic and ephemeral translation table, for ICMP"""
    def __init__(self, life_time=ICMP_LIFE_TIME):
        self.entries = {} # ICMP ID -> (Private IP, life time)
        self.life_time = life_time

    def update(self, id_icmp, priv_ip):
        """Store private ip and port to make a translation"""
        self.entries[id_icmp] = (priv_ip, time.time())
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
        self.MIN_PORT = PAT_PORT_MIN
        self.MAX_PORT = PAT_PORT_MAX
        self.current_port = self.MIN_PORT
        self.nat_table = NATTable()
        self.icmp_table = ICMPTable()

        # ARP Stuff
        self.arp_table = ARPTable(timeout=ARP_TIMEOUT)
        self.pending_packets = {} # NOTE: dstip -> (event, packet, port)
        self.arp_requests = {} # NOTE: target_ip -> time

    def get_free_port(self, protocol):
        """Finds and returns free ports for NAT Translation"""
        start_port = self.current_port
    
        while True:
            port_to_try = self.current_port
        
            self.current_port += 1
            if self.current_port > self.MAX_PORT:
                self.current_port = self.MIN_PORT  
            
            if not self.nat_table.port_in_use(protocol, port_to_try):
                return port_to_try
            
            if self.current_port == start_port:
                log_color(RED, "ERROR NAT: No hay puertos disponibles")
                return None

    def _handle_PacketIn(self, event):
        # breakpoint()
        if not event.parsed.parsed:
            log.warning("[DROP] PacketIn con trama no reconocida. POX no pudo decodificar el paquete.")
            return
        print(f"tipos: arp {ethernet.ARP_TYPE} ip: {ethernet.IP_TYPE}")
        print(f"recibido PacketIn: tipo {event.parsed.type}")
        
        if event.parsed.type == ethernet.ARP_TYPE:
            self.handle_arp(event)
        elif event.parsed.type == ethernet.IP_TYPE:
            self.handle_ip(event)
        else:
            log_color(YELLOW, f"Paquete ignorado: protocolo distinto de IPv4 o ARP. (tipo: {event.parsed.type})")

    def _handle_FlowRemoved(self, event):
        """Libera reactivamente el puerto público de un mapeo NAT cuando alguno
        de los flows que lo usaban expira (en vez de esperar a que lo pisotee
        el chequeo perezoso por tiempo en NATTable)."""
        match = event.ofp.match
        protocol = match.nw_proto
        if protocol not in (ipv4.TCP_PROTOCOL, ipv4.UDP_PROTOCOL):
            return

        if match.nw_dst == PUBLIC_IP:
            # Era el flujo de respuesta (entrante): el puerto público está en tp_dst
            mapping = self.nat_table.peek_priv(protocol, match.tp_dst)
            if mapping is None:
                return
            priv_ip, priv_port = mapping
        else:
            # Era el flujo saliente: el propio match ya identifica el mapeo
            priv_ip, priv_port = match.nw_src, match.tp_src

        self.nat_table.release_flow(protocol, priv_ip, priv_port)
        log_color(YELLOW, f"FlowRemoved: liberando referencia NAT de {priv_ip}:{priv_port} (proto {protocol})")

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
            if not ip_pkt.dstip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):          
                log_color(GREEN, f"MATCH: {ip_pkt.dstip} es público -> enrutando a público")

                pub_port = None
                if payload_protocol == ipv4.ICMP_PROTOCOL:
                    icmp_pkt = ip_pkt.payload
                    id_icmp = icmp_pkt.payload.id
                    if not self.icmp_table.is_translatable(id_icmp):
                        self.icmp_table.update(id_icmp, ip_pkt.srcip)
                elif payload_protocol == ipv4.TCP_PROTOCOL or payload_protocol == ipv4.UDP_PROTOCOL:
                    tp_pkt = ip_pkt.payload
                    src_port = tp_pkt.srcport
                    pub_port = self.nat_table.lookup_outbound(payload_protocol, ip_pkt.srcip, src_port)
                    if pub_port is None:
                        pub_port = self.get_free_port(payload_protocol)
                        self.nat_table.add(payload_protocol, ip_pkt.srcip, src_port, pub_port)

                dst_ip = ip_pkt.dstip
                dst_mac = self.arp_table.lookup(dst_ip)

                if dst_mac is None:
                    log_color(RED, f"ARP: MAC desconocida para {dst_ip}. Enviando solicitud ARP...")
                    if dst_ip not in self.pending_packets:
                        self.pending_packets[dst_ip] = []
                    self.pending_packets[dst_ip].append((event, packet, in_port))
                    self.send_arp_request(dst_ip, PUBLIC_MAC, PUBLIC_IP, PUBLIC_PORT)
                    return

                self.install_outbound_flow(event, packet, ip_pkt, in_port, dst_mac, pub_port)
            else:
                log_color(GREEN, f"Match: {ip_pkt.dstip} es privado -> enrutando dentro de subnet.")
                dst_ip = ip_pkt.dstip
                dst_entry = self.arp_table.lookup_with_port(dst_ip)

                if dst_entry is None:
                    log_color(RED, f"ARP: MAC desconocida para {dst_ip}. Enviando solicitud ARP...")
                    if dst_ip not in self.pending_packets:
                        self.pending_packets[dst_ip] = []
                    self.pending_packets[dst_ip].append((event, packet, in_port))
                    self.send_arp_request(dst_ip, PRIVATE_MAC, PRIVATE_IP, of.OFPP_FLOOD)
                    return

                dst_mac, dst_port = dst_entry
                self.install_subnet_flow(event, packet, ip_pkt, in_port, dst_mac, dst_port)
  
        elif ip_pkt.dstip == PUBLIC_IP:
            log_color(GREEN, f"MATCH: {ip_pkt.dstip} es la IP pública del NAT -> traduciendo hacia privado")

            priv_port = None
            if payload_protocol == ipv4.ICMP_PROTOCOL:
                id_icmp = ip_pkt.payload.payload.id
                dst_ip = self.icmp_table.lookup(id_icmp)
            elif payload_protocol == ipv4.TCP_PROTOCOL or payload_protocol == ipv4.UDP_PROTOCOL:
                tp_pkt = ip_pkt.payload
                mapping = self.nat_table.lookup_inbound(payload_protocol, tp_pkt.dstport)
                dst_ip, priv_port = mapping if mapping is not None else (None, None)
            else:
                dst_ip = None

            if dst_ip is None:
                log_color(RED, "NAT: sin traducción para el paquete entrante. Descartando.")
                return
            dst_entry = self.arp_table.lookup_with_port(dst_ip)

            if dst_entry is None:
                log_color(RED, f"ARP: MAC desconocida para {dst_ip}. Enviando solicitud ARP...")
                if dst_ip not in self.pending_packets:
                    self.pending_packets[dst_ip] = []
                self.pending_packets[dst_ip].append((event, packet, in_port))
                self.send_arp_request(dst_ip, PRIVATE_MAC, PRIVATE_IP, of.OFPP_FLOOD)
                return

            dst_mac, dst_port = dst_entry
            self.install_inbound_flow(event, packet, ip_pkt, in_port, dst_mac, dst_ip, priv_port, dst_port)
    
        else:
            log_color(RED, f"NO MATCH: {ip_pkt.srcip} no pertenece a {PRIVATE_SUBNET}/{PRIVATE_MASK}")

    def install_outbound_flow(self, event, packet, ip_pkt, in_port, dst_mac, pub_port):
        """Install flows and forward outbound packet (private -> public)"""
        log_color(GREEN, f"Instalando flujo saliente: {PUBLIC_IP} -> {ip_pkt.dstip}")
        
        # Instalar Flujo Saliente
        fm = of.ofp_flow_mod()
        fm.idle_timeout = FLOW_IDLE_TIMEOUT
        fm.flags = of.OFPFF_SEND_FLOW_REM
        # Filtro (Saliente)
        fm.match.nw_src = ip_pkt.srcip
        fm.match.nw_dst = ip_pkt.dstip
        fm.match.dl_type = ethernet.IP_TYPE
        fm.match.in_port = in_port
        fm.match.nw_proto = ip_pkt.protocol
        if pub_port is not None:
            fm.match.tp_src = ip_pkt.payload.srcport
            fm.match.tp_dst = ip_pkt.payload.dstport

        # Acción (Saliente): IP/puerto origen privados -> IP pública/puerto público
        fm.actions.append(of.ofp_action_nw_addr.set_src(PUBLIC_IP))
        if pub_port is not None:
            fm.actions.append(of.ofp_action_tp_port.set_src(pub_port))
        fm.actions.append(of.ofp_action_dl_addr.set_src(PUBLIC_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
        self.connection.send(fm)
        
        # Instalar Flujo Entrante (para respuesta)
        fm_back = of.ofp_flow_mod()
        fm_back.idle_timeout = FLOW_IDLE_TIMEOUT
        fm_back.flags = of.OFPFF_SEND_FLOW_REM
        # Filtro (Entrante)
        fm_back.match.nw_src = ip_pkt.dstip
        fm_back.match.nw_dst = PUBLIC_IP
        fm_back.match.dl_type = ethernet.IP_TYPE
        fm_back.match.in_port = PUBLIC_PORT
        fm_back.match.nw_proto = ip_pkt.protocol
        if pub_port is not None:
            fm_back.match.tp_src = ip_pkt.payload.dstport
            fm_back.match.tp_dst = pub_port
        
        src_mac = self.arp_table.lookup(ip_pkt.srcip)
        if src_mac is None:
            log_color(RED, f"WARNING: no encuentro MAC para {ip_pkt.srcip}")
            src_mac = packet.src  # Fallback to current packet's source MAC
        
        # Acción (Entrante): IP pública/puerto público -> IP/puerto privados
        fm_back.actions.append(of.ofp_action_nw_addr.set_dst(ip_pkt.srcip))
        if pub_port is not None:
            fm_back.actions.append(of.ofp_action_tp_port.set_dst(ip_pkt.payload.srcport))
        fm_back.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
        fm_back.actions.append(of.ofp_action_dl_addr.set_dst(src_mac))
        fm_back.actions.append(of.ofp_action_output(port=in_port))
        self.connection.send(fm_back)

        if pub_port is not None:
            # fm + fm_back dependen del mismo mapeo NAT: 2 referencias activas
            self.nat_table.mark_flows_installed(ip_pkt.protocol, ip_pkt.srcip, ip_pkt.payload.srcport, count=2)

        # Reenviar paquete actual con MACs actualizadas
        packet.src = PUBLIC_MAC
        packet.dst = dst_mac
        ip_pkt.srcip = PUBLIC_IP
        if pub_port is not None:
            ip_pkt.payload.srcport = pub_port
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=PUBLIC_PORT))
        self.connection.send(msg)
        
        log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} -> {ip_pkt.dstip} | {PUBLIC_MAC} -> {dst_mac} | Out: {PUBLIC_PORT}")
    
    def install_inbound_flow(self, event, packet, ip_pkt, in_port, dst_mac, priv_ip, priv_port, dst_port):
        """Install inbound flow (public -> private)"""
        log_color(GREEN, f"Instalando flujo entrante: {PRIVATE_IP} -> {ip_pkt.dstip}")


        fm = of.ofp_flow_mod()
        fm.idle_timeout = FLOW_IDLE_TIMEOUT
        fm.flags = of.OFPFF_SEND_FLOW_REM
        fm.match.nw_src = ip_pkt.srcip
        fm.match.nw_dst = ip_pkt.dstip
        fm.match.nw_proto = ip_pkt.protocol
        if priv_port is not None:
            fm.match.tp_src = ip_pkt.payload.srcport
            fm.match.tp_dst = ip_pkt.payload.dstport
        fm.match.dl_type = ethernet.IP_TYPE
        fm.match.in_port = in_port

        # Des-traducción: IP pública/puerto público -> IP/puerto privados
        fm.actions.append(of.ofp_action_nw_addr.set_dst(priv_ip))
        if priv_port is not None:
            fm.actions.append(of.ofp_action_tp_port.set_dst(priv_port))
        fm.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_output(port=dst_port))
        self.connection.send(fm)

        if priv_port is not None:
            self.nat_table.mark_flows_installed(ip_pkt.protocol, priv_ip, priv_port, count=1)


        packet.src = PRIVATE_MAC
        packet.dst = dst_mac
        ip_pkt.dstip = priv_ip
        if priv_port is not None:
            ip_pkt.payload.dstport = priv_port
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=dst_port))
        self.connection.send(msg)

        log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} -> {ip_pkt.dstip} | {PRIVATE_MAC} -> {dst_mac} | Out: {dst_port}")

    def install_subnet_flow(self, event, packet, ip_pkt, in_port, dst_mac, dst_port):
        """Install inbound flow (public -> private)"""
        log_color(GREEN, f"Instalando flujo entrante: {ip_pkt.srcip} -> {ip_pkt.dstip}")


        fm = of.ofp_flow_mod()
        fm.idle_timeout = FLOW_IDLE_TIMEOUT
        fm.match.nw_src = ip_pkt.srcip
        fm.match.nw_dst = ip_pkt.dstip
        fm.match.dl_type = ethernet.IP_TYPE
        fm.match.in_port = in_port

        fm.actions.append(of.ofp_action_dl_addr.set_src(PRIVATE_MAC))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
        fm.actions.append(of.ofp_action_output(port=dst_port))

        self.connection.send(fm)


        packet.src = PRIVATE_MAC
        packet.dst = dst_mac
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=dst_port))
        self.connection.send(msg)
        
        log_color(CYAN, f"ENVIANDO: {ip_pkt.srcip} -> {ip_pkt.dstip} | {PRIVATE_MAC} -> {dst_mac} | Out: {dst_port}")


    def handle_arp(self, event):
        # breakpoint()
        packet = event.parsed
        arp_pkt = packet.payload
        in_port = event.port
        
        log_color(CYAN, f"ARP: {arp_pkt.opcode} | {arp_pkt.protosrc} -> {arp_pkt.protodst}")
        
        # El controller se guarda la MAC si no la tenía ya en su MAC table.
        if arp_pkt.protosrc != IPAddr("0.0.0.0"):
            if not self.arp_table.lookup(arp_pkt.protosrc):
                self.arp_table.update(arp_pkt.protosrc, arp_pkt.hwsrc, in_port)
            else:
                log_color(CYAN, f"ARP: {arp_pkt.protosrc} ya estaba en la tabla ARP")
        
        # Me fijo si no es reply o request
        if arp_pkt.opcode == arp.REQUEST:
            target_ip = arp_pkt.protodst
            
            if target_ip == PRIVATE_IP:
                self.send_arp_reply(arp_pkt.hwsrc, arp_pkt.protosrc, PRIVATE_MAC, PRIVATE_IP, in_port)
                return
            elif target_ip == PUBLIC_IP:
                self.send_arp_reply(arp_pkt.hwsrc, arp_pkt.protosrc, PUBLIC_MAC, PUBLIC_IP, in_port)
                return
            elif target_ip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
                dst_ip = arp_pkt.protodst
                dst_mac = self.arp_table.lookup(dst_ip)
                if dst_mac is None: # NOTE: Me guardo el ARP Rq
                    log_color(RED, f"ARP: MAC desconocida para {dst_ip} dentro de subnet -> mando broadcast.")
                    if dst_ip not in self.pending_packets:
                        self.pending_packets[dst_ip] = []
                    self.pending_packets[target_ip].append((event, packet, in_port))
                    self.send_arp_request(dst_ip, PRIVATE_MAC, PRIVATE_IP, of.OFPP_FLOOD)
                else:
                    log_color(GREEN, f"ARP: MAC conocida para {dst_ip}. Enviando respuesta...")
                    
                    self.send_arp_reply(arp_pkt.hwsrc, arp_pkt.protosrc, dst_mac, dst_ip, in_port)

                

        
        elif arp_pkt.opcode == arp.REPLY:
            target_ip = arp_pkt.protosrc
            target_mac = arp_pkt.hwsrc
            self.arp_table.update(target_ip, target_mac, in_port)

            if target_ip in self.pending_packets: #NOTE - Proceso paquetes pendientes.
                log_color(GREEN, f"ARP Reply procesada: {target_ip} -> {target_mac}. enviando paquetes pendientes...")
                for pending_event, pending_packet, pending_port in self.pending_packets[target_ip]:
                    if pending_packet.type == ethernet.IP_TYPE:
                        self.handle_ip(pending_event)
                    elif pending_packet.type == ethernet.ARP_TYPE:
                        self.handle_arp(pending_event)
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
            if time.time() - self.arp_requests[target_ip] < ARP_REQUEST_COOLDOWN:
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
