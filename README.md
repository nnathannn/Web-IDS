# CSCD58 Assignment 3 

## Group Details
- Nathanael Kevin Sitepu - 1011269510
- Christopher Lee - 1009161764
- Bobby Adi Salim - 1010110684

### Contribution Details:

- **Kevin**: 
  - Created the mininet topology which includes: segregated private network topology, port mirroring,
    routing tables, port forwarding to enable connection between mininet and personal devices.

 **Chris**: 
  - 

- **Bobby**:
  - 

## Topology
  The topology of this project consists of a private network with a server, private device, and the IDS.
  All are connected trough a switch that is behind a gateway that is the only access point to the 
  external network. Outside of the network there is an external device and two root nodes to connect to
  your personal devices

## Setting up
  To setup the mininet topology, run ```sudo python3 network.py```. In order to connect to your personal
  device, on a different terminal that is connected to the VM instead of the mininet CLI, run 
  ```socat TCP-LISTEN:8080,fork,reuseaddr TCP:10.0.0.1:8080```.
  

## Test Cases


