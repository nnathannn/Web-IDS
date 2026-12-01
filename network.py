# from http.server import BaseHTTPRequestHandler, HTTPServer
# import ssl
from mininet.net import Mininet
from mininet.node import Controller, RemoteController
from mininet.nodelib import NAT
from mininet.log import setLogLevel, info
from mininet.cli import CLI
from mininet.topo import Topo
from mininet.util import quietRun
from mininet.moduledeps import pathCheck
import random

class IDSTopo(Topo):    
    def __init__( self, *args, **kwargs ):
        Topo.__init__( self, *args, **kwargs )

        # Three hosts in a private network
        server = self.addHost('server', ip='10.0.0.1/24')
        ids = self.addHost('ids', ip='10.0.0.2/24')
        device = self.addHost('device', ip='10.0.0.3/24')
        # Switch connecting the three devices
        s1 = self.addSwitch('s1')
        # Router that acts as a gateway
        router = self.addHost('gateway', ip='10.0.0.254/24')
        # Two external hosts that will act as clients
        ext1 = self.addHost('ext1', ip='10.0.3.1/24')
        ext2 = self.addHost('ext2', ip='10.0.4.1/24')
        # A root node that will serve the connections between the VM and mininet
        root = self.addNode('root', inNamespace=False, ip='10.1.0.1/24')
        # Switch connecting the two external hosts and the root
        s2 = self.addSwitch('s2')

        # Connecting the three hosts to the switch
        self.addLink(server, s1)
        self.addLink(ids, s1)
        self.addLink(device, s1)
        # Connecting the switch and router
        self.addLink(s1, router)
        # Connecting the router and the two external clients
        self.addLink(router, ext1)
        self.addLink(router, ext2)
        # Connecting the two external clients and root to the switch
        self.addLink(ext1, s2)
        self.addLink(ext2, s2)
        self.addLink(root, s2)

# Initializing the topology
topo = IDSTopo()
net = Mininet(topo=topo, controller=Controller)
net.start()

# Retrieving all nodes
gw, server, ids, device, s1, ext1, ext2, root = net.get('gateway', 'server', 'ids', 'device', 's1', 'ext1', 'ext2', 'root')

# Assign the addresses for each interface of the gateway
gw.cmd('ip addr add 10.0.3.254/24 dev gateway-eth1')
gw.cmd('ip addr add 10.0.4.254/24 dev gateway-eth2')

# As external hosts have two connections add interface to connect to root node
ext1.cmd('ip addr add 10.1.0.2/24 dev ext1-eth1')
ext2.cmd('ip addr add 10.1.0.3/24 dev ext2-eth1')

# Add default routes for each hosts corresponding to the topology
# The three private devices all go through gateway
server.cmd('ip route add default via 10.0.0.254')
ids.cmd('ip route add default via 10.0.0.254')
device.cmd('ip route add default via 10.0.0.254')
# Both the external hosts go through the gateway
ext1.cmd('ip route add default via 10.0.3.254')
ext2.cmd('ip route add default via 10.0.4.254')

# Enable packet forwarding for gateway and local connections
gw.cmd('sysctl -w net.ipv4.ip_forward=1')

# Enable it such that ext1 and ext2 acts as proxies
ext1.cmd('socat TCP-LISTEN:10000,fork,reuseaddr TCP:10.0.0.1:443 &')
ext2.cmd('socat TCP-LISTEN:10000,fork,reuseaddr TCP:10.0.0.1:443 &')

# Establish connection between local and mininet
root.cmd('socat TCP-LISTEN:8080,fork,reuseaddr TCP:10.1.0.2:10000 &')
root.cmd('socat TCP-LISTEN:8081,fork,reuseaddr TCP:10.1.0.3:10000 &')

# Configure switch to copy and route all incoming packets to IDS
s1.cmd('ovs-ofctl del-flows s1')
s1.cmd('ovs-ofctl add-flow s1 "priority=0,actions=normal"')
s1.cmd('ovs-ofctl add-flow s1 "priority=0,actions=output:2,normal"')

# Start both external hosts in the virtual environment
ext1.cmd('source venv/bin/activate')
ext1.cmd('cd mallory')
ext2.cmd('source venv/bin/activate')
ext2.cmd('cd mallory')

# Starting IDS program on ids
ids.cmd('source venv/bin/activate')
ids.cmd('python3 ids.py --iface ids-eth0 &')

# Start the server on the server node
server.cmd('source venv/bin/activate')
server.cmd('cd serv')
server.cmd('python3 server.py &')
# server.cmd('xterm -hold -e "python3 server.py" &')

try:
    CLI(net)
finally:
    net.stop()
