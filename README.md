# Web IDS

## Group Details
- Nathanael Kevin Sitepu - 1011269510
- Christopher Lee - 1009161764
- Bobby Adi Salim - 1010110684

## Topology
  The topology of this project consists of a private network with a server, private device, and the IDS.
  All are connected trough a switch that is behind a gateway that is the only access point to the 
  external network. Outside of the network there are two external hosts that can act as clients for the 
  server. Finally, the two external hosts are connected to a root node as a bridge to the VM.

## Setting up 
  To setup the mininet topology, run ```sudo python3 network.py```. Running this script initializes the
  topology in mininet. Furthermore, it also starts the server and IDS on their corresponding devices in
  the background. To test any functionality, you can simply access the server through 
  ```https://{{ VM IP Address }}:8080```. Additionally, accessing through the 8081 port will connect to
  the server using a different host inside the mininet, effectively using a different IP address.

## Test Cases
  First, logging in as alice with user ```alice``` and password ```alice``` allows the server to recognize 
  that specific IP and fingerprint to be associated to alice.

  Logging in as alice through port 8081 (different internal IP) logs the entry 
  ```json
  {
    "timestamp": "2026-12-01T03:10:25.415291+00:00",
    "event_type": "IP_MISMATCH",
    "source_ip": "10.0.4.1",
    "username": "alice",
    "details": {"known_ip": "10.0.3.1", "observed_ip": "10.0.4.1", "severity": "MEDIUM"}
  }```


