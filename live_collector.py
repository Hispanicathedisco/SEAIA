import time
import requests
import win32evtlog
import xml.etree.ElementTree as ET
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configuration
URL = "http://127.0.0.1:8443/api/ingest"
AUTH = ("seaia", "change-me-please")
LOG_TYPE = 'Microsoft-Windows-Sysmon/Operational'
QUERY = "*[System[(EventID=1 or EventID=3)]]"

def parse_sysmon_xml(xml_str, host_name):
    try:
        root = ET.fromstring(xml_str)
        ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        
        event_id = int(root.find('.//e:EventID', ns).text)
        time_created = root.find('.//e:TimeCreated', ns).attrib['SystemTime']
        
        data = {}
        for d in root.findall('.//e:EventData/e:Data', ns):
            data[d.attrib['Name']] = d.text

        return {
            "timestamp": time_created,
            "host": host_name,
            "event_id": event_id,
            "event_type": "process" if event_id == 1 else "network",
            "process": data.get('Image', '').split('\\')[-1] if data.get('Image') else None,
            "pid": int(data.get('ProcessId', 0)),
            "parent_pid": int(data.get('ParentProcessId', 0)) if 'ParentProcessId' in data else None,
            "parent_process": data.get('ParentImage', '').split('\\')[-1] if data.get('ParentImage') else None,
            "command_line": data.get('CommandLine', ''),
            "user": data.get('User', ''),
            "dest_ip": data.get('DestinationIp'),
            "dest_port": int(data.get('DestinationPort')) if data.get('DestinationPort') else None
        }
    except Exception as e:
        return None

def main():
    host_name = "WIN11-LAB"
    print(f"Starting live collector for {LOG_TYPE}...")
    
    # Get the initial latest record ID
    h_query = win32evtlog.EvtQuery(LOG_TYPE, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection, QUERY)
    events = win32evtlog.EvtNext(h_query, 1)
    
    last_record_id = 0
    if events:
        xml_str = win32evtlog.EvtRender(events[0], win32evtlog.EvtRenderEventXml)
        root = ET.fromstring(xml_str)
        ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        last_record_id = int(root.find('.//e:EventRecordID', ns).text)
        # Attempt to close the handle using its Close() method (fallback if not available)
        try:
            events[0].Close()
        except AttributeError:
            pass  # Garbage collection will handle it
    
    # Close the query handle if possible
    try:
        h_query.Close()
    except AttributeError:
        pass
    
    print(f"Tracking from EventRecordID {last_record_id}.")
    print("Waiting for new live events... (Try opening Notepad or running 'curl.exe https://www.google.com')")
    
    while True:
        h_query = win32evtlog.EvtQuery(LOG_TYPE, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection, QUERY)
        events = win32evtlog.EvtNext(h_query, 20)
        
        new_events = []
        if events:
            for event in events:
                xml_str = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
                root = ET.fromstring(xml_str)
                ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
                record_id = int(root.find('.//e:EventRecordID', ns).text)
                
                if record_id > last_record_id:
                    new_events.append((record_id, xml_str))
                
                try:
                    event.Close()
                except AttributeError:
                    pass
        
        try:
            h_query.Close()
        except AttributeError:
            pass
        
        if new_events:
            new_events.sort(key=lambda x: x[0])
            last_record_id = new_events[-1][0]
            
            batch = []
            for rec_id, xml_str in new_events:
                parsed = parse_sysmon_xml(xml_str, host_name)
                if parsed:
                    batch.append(parsed)
            
            if batch:
                try:
                    resp = requests.post(URL, json=batch, auth=AUTH, verify=False)
                    if resp.status_code == 200:
                        print(f"✅ Sent {len(batch)} events. Result: {resp.json()}")
                    else:
                        print(f"❌ Server error: {resp.status_code} - {resp.text}")
                except Exception as e:
                    print(f"❌ Connection error: {e}")
        
        time.sleep(2)

if __name__ == "__main__":
    main()