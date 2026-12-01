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

  The server and IDS are labelled server and ids respectively. The external hosts are labelled ext1 and ext2.
  The IP of the server will be `10.0.0.1`. The IP of the two external hosts will be `10.0.3.1` and `10.0.4.1`
  respectively.

## Setting up 
  In the virtual machine, ensure that there is a host-only network adapter. To setup the mininet topology,
  run ```sudo python3 network.py```. Running this script initializes the topology in mininet. Furthermore, 
  it also starts the server and IDS on their corresponding devices in the background. To test any 
  functionality, you can simply access the server through ```https://{{ VM IP Address }}:8080```. 
  Additionally, accessing through the 8081 port will connect to the server using a different host inside 
  the mininet, effectively using a different IP address.

## Test Cases
  First, logging in as alice with user ```alice``` and password ```alice``` allows the server to recognize 
  that specific IP and fingerprint to be associated to alice.

  In `serv/server_logs.jsonl`, the possible logs are,

  Logging in as alice through port 8081 (different internal IP) logs the entry
  ```json
   {
    "timestamp": "2026-12-01T03:10:25.415291+00:00",
    "event_type": "IP_MISMATCH",
    "source_ip": "10.0.4.1",
    "username": "alice",
    "details": {
      "known_ip": "10.0.3.1",
      "observed_ip": "10.0.4.1",
      "severity": "MEDIUM"
    }
  }
  ```

  Logging in as alice through a different browser logs the entry
  ```json
  {
     "timestamp":"2026-12-01T03:11:52.770802+00:00",
     "event_type":"FINGERPRINT_MISMATCH",
     "source_ip":"10.0.3.1",
     "username":"alice",
     "details":{
        "severity":"MEDIUM",
        "description":"Browser fingerprint differs from user's known fingerprint",
        "known_fingerprint":{
           "ua":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
           "platform":"Windows",
           "lang":"en-CA",
           "tz":"America/Toronto",
           "screen":{
              "w":1536,
              "h":864,
              "dpr":1.25,
              "depth":24
           },
           "cores":16,
           "touch":0,
           "webdriver":false
        },
        "observed_fingerprint":{
           "ua":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
           "platform":"Windows",
           "lang":"en-US",
           "tz":"America/Toronto",
           "screen":{
              "w":1536,
              "h":864,
              "dpr":1.25,
              "depth":24
           },
           "cores":16,
           "touch":0,
           "webdriver":false
        }
     }
  }
```

Attempting an SQL injection will log
```json
  {
    "timestamp": "2026-12-01T02:33:32.828999+00:00",
    "event_type": "SQLI_ATTEMPT",
    "source_ip": "10.0.3.1",
    "username": "' OR 1=1--",
    "details": {
      "field": "username",
      "fingerprints": "s&1c",
      "severity": "HIGH"
    }
  }
```

Attempting an XSS attack will log
```json
  {
    "timestamp": "2026-12-01T02:32:08.750101+00:00",
    "event_type": "XSS_ATTEMPT",
    "source_ip": "10.0.3.1",
    "username": "<script>alert(1)</script>",
    "details": {
      "field": "username",
      "reason": "input contains HTML/script injection",
      "severity": "HIGH"
    }
  }
```

Logging in as alice through both a different browser and port 8081 (different internal IP) will log both entries.

Running the [curl script](mallory/curl_cffi_atl.py) logs the entry
```json
  {
    "timestamp": "2026-12-01T00:08:06.972022",
    "event_type": "FINGERPRINT_MISMATCH",
    "source_ip": "10.0.3.1",
    "username": "alice",
    "details": {
      "severity": "MEDIUM",
      "description": "Browser fingerprint differs from user's known fingerprint",
      "known_fingerprint": {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
        "platform": "Windows",
        "lang": "en-CA",
        "tz": "America/Toronto",
        "screen": {
          "w": 1536,
          "h": 864,
          "dpr": 1.25,
          "depth": 24
        },
        "cores": 16,
        "touch": 0,
        "webdriver": false
      },
      "observed_fingerprint": {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "platform": "Windows",
        "lang": "en-US",
        "tz": "America/Toronto",
        "screen": {
          "w": 1920,
          "h": 1080,
          "dpr": 1,
          "depth": 24
        },
        "cores": 8,
        "touch": 0,
        "webdriver": false
      }
    }
  }
```

In `ids_logs.jsonl`, the possible logs are,

Running the [low_cipher_count script](mallory/low_cipher_count.py) logs the entry
```json
  {
    "timestamp": "2026-11-30T22:07:48.248575",
    "event_type": "LOW_TLS_CIPHER_COUNT",
    "source_ip": "10.0.3.1",
    "source_port": 56700,
    "details": {
      "cipher_count": 1,
      "threshold": 2,
      "severity": "LOW"
    }
  }
```

Running the [outdated_tls script](mallory/outdates_tls.py) logs the entry
```json
  {
    "timestamp": "2026-11-30T23:48:57.751258",
    "event_type": "LOW_TLS_CIPHER_COUNT",
    "source_ip": "10.0.3.1",
    "source_port": 33240,
    "details": {
      "cipher_count": 1,
      "threshold": 2,
      "severity": "LOW"
    }
  }
```

Running the [naive_login script](mallory/naive_login.py) logs the entry
```json
  {
    "timestamp": "2026-12-01T00:12:50.434715",
    "event_type": "MISSING_FINGERPRINT",
    "source_ip": "10.0.3.1",
    "username": "alice",
    "details": "No JS POST request received within 10 s"
  }
```

Running the [tls_flood script](mallory/tls_flood.py) could possibly log three entries 
depending on the frequency. The three entries are
```json
  {
    "timestamp": "2026-11-30T22:41:28.803053",
    "event_type": "TLS_CONNECTION_RATE_SUSPICIOUS",
    "source_ip": "10.0.3.1",
    "source_port": 60866,
    "details": {
      "tls_connections": 20,
      "threshold": 20,
      "window_seconds": 20,
      "severity": "SUSPICIOUS"
    }
  }
```
```json
  {
    "timestamp": "2026-11-30T22:41:29.164988",
    "event_type": "TLS_CONNECTION_RATE_HIGH_ACTIVITY",
    "source_ip": "10.0.3.1",
    "source_port": 60926,
    "details": {
      "tls_connections": 50,
      "threshold": 50,
      "window_seconds": 20,
      "severity": "HIGH_ACTIVITY"
    }
  }
```
```json
  {
    "timestamp": "2026-11-30T22:41:29.767507",
    "event_type": "TLS_CONNECTION_RATE_POTENTIALLY_MALICIOUS",
    "source_ip": "10.0.3.1",
    "source_port": 32794,
    "details": {
      "tls_connections": 100,
      "threshold": 100,
      "window_seconds": 20,
      "severity": "POTENTIALLY_MALICIOUS"
    }
  }
```
