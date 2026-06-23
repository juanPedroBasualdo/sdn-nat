# TA-048 Redes - Trabajo Práctico 2: SDN / NAT

## Entorno de Trabajo y Ejecución

### Requisitos

- Python 3
- Mininet
- POX controller

### Instalación de POX

Clonar el repositorio oficial:
https://github.com/noxrepo/pox.git

### Ubicación del controlador

El archivo (`protorouter.py`) debe ubicarse en el directorio `pox/ext/`

### Ejecución del controlador

Desde una terminal, ejecutar:  
`python3 pox/pox.py log.level --DEBUG protorouter`

### Ejecución de la topología

En otra terminal, ejecutar:  
`sudo python3 topo.py`

### Orden de ejecución recomendado

- Iniciar el controlador POX.
- Ejecutar la topología en Mininet.
- Verificar que el switch se conecte al controlador.

### Verificación básica

- Iniciar la red.
- Desde la CLI de Mininet:
    - Probar conectividad: `h2 ping h1`

## Verificaciones dadas por Hugo

### Preparación

1. Modificar, de acuerdo a lo indicado por los docentes, las direcciones IP y/o MAC parametrizadas en los scripts Python.
2. Iniciar el controlador en una terminal:
    - `python3 pox.py <controller_file>`
3. Ejecutar la topología en otra terminal:
    - `sudo python3 topo.py`
4. Abrir, desde mininet, terminales xterm para el server y clientes:
    - `mininet> xterm h1 h2 h3` **(*)**
 
 
    **(*)** El tamaño de font se puede ajustar con Ctrl + Botón Derecho o lanzándolo con mininet> h1 xterm -fa Monospace -fs <tamaño> &
    
### Prueba con Server y Un Cliente

1. Iniciar Wireshark tanto en el cliente como en el servidor:
    - `mininet> h2 wireshark >/dev/null 2>&1 &`
    - `mininet> h1 wireshark >/dev/null 2>&1 &`
2. Correr el server iperf desde la xterm de h1:
    - `iperf -s`
3. Iniciar capturas en ambas instancias de Wireshark.
4. Ejecutar cliente iperf desde la xterm de h2:
    - `iperf -c <ip_h1>`
5. Verificar:
    - Que la conexión llegue al server iperf desde la IP pública del NAT.
    - La traducción de IP y puerto origen (visibles en las salidas de iperf).
    - Los paquetes observados en Wireshark:
    - Intercambio de ARP (requests y replies)
    - IPs, MACs, puertos TCP/UDP, etc..
    - La instalación de flujos en el switch:
        - `sudo ovs-ofctl dump-flows s1` en otra terminal de Linux.
    - Interpretar el significado de los principales campos de los flujos instalados.
6. Repetir con UDP.

### Prueba con Múltiples Clientes

1. Ejecutar simultáneamente 2 o 3 clientes iperf desde distintos hosts de la red privada.
2. Realizar las pruebas tanto con TCP como con UDP.
3. Verificar, mediante las salidas de iperf, la traducción de direcciones IP y puertos para cada conexión.
4. Explicar cómo la implementación distingue y mantiene el estado de múltiples conexiones concurrentes.

### Explicación de la implementación

Durante la demo, cualquiera de los integrantes del grupo podrá ser consultado sobre la implementación. Todos deberán poder explicar:
- La resolución dinámica de ARP.
- La estructura de la tabla NAT/PAT utilizada.
- La asignación de puertos públicos.
- La instalación y expiración de flujos OpenFlow.
- Cómo se maneja el envío de paquetes cuando aún no se conoce la dirección MAC de destino.

## Recomendación repasar del Kurose los siguientes temas:
- 4.3.3 Network Address Translation (NAT)
- 4.4 Generalized Forwarding and SDN, incluyendo:
    - 4.4.1 Match
    - 4.4.2 Action
    - 4.4.3 OpenFlow Examples of Match-plus-action in Action
- 6.4 Switched Local Area Networks, incluyendo:
    - 6.4.1 Link-Layer Addressing and ARP
    - 6.4.3 Link-Layer Switches
