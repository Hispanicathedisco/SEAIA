"""Contract checks for SEAIA's recommended Sysmon policy."""

from pathlib import Path
from xml.etree import ElementTree


CONFIG = Path(__file__).parents[1] / "collector" / "config" / "sysmon-seaia.xml"


def test_sysmon_policy_is_well_formed_and_uses_the_validated_schema():
    root = ElementTree.parse(CONFIG).getroot()

    assert root.tag == "Sysmon"
    assert root.attrib == {"schemaversion": "4.90"}
    assert root.findtext("HashAlgorithms") == "SHA256"
    assert root.findtext("CheckRevocation") == "True"


def test_sysmon_policy_collects_the_sources_used_by_the_converter():
    filtering = ElementTree.parse(CONFIG).getroot().find("EventFiltering")
    assert filtering is not None

    rules = {child.tag: child for child in filtering}
    assert set(rules) == {
        "ProcessCreate", "NetworkConnect", "DnsQuery", "FileCreate", "RegistryEvent"
    }
    assert rules["ProcessCreate"].attrib == {"onmatch": "exclude"}
    assert rules["DnsQuery"].attrib == {"onmatch": "exclude"}
    assert rules["NetworkConnect"].attrib == {"onmatch": "exclude"}
    assert rules["FileCreate"].attrib == {"onmatch": "include"}
    assert rules["RegistryEvent"].attrib == {"onmatch": "include"}


def test_sysmon_policy_excludes_only_loopback_network_destinations():
    network = ElementTree.parse(CONFIG).getroot().find("EventFiltering/NetworkConnect")
    assert network is not None

    exclusions = [(node.tag, node.attrib, node.text) for node in network]
    assert exclusions == [
        ("DestinationIp", {"condition": "is"}, "127.0.0.1"),
        ("DestinationIp", {"condition": "is"}, "::1"),
    ]


def test_sysmon_policy_has_bounded_file_and_registry_filters():
    root = ElementTree.parse(CONFIG).getroot()
    file_rule = root.find("EventFiltering/FileCreate")
    registry_rule = root.find("EventFiltering/RegistryEvent")
    assert file_rule is not None and registry_rule is not None

    assert [node.text for node in file_rule] == [
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js"
    ]
    assert all(node.tag == "TargetFilename" for node in file_rule)
    assert all(node.attrib == {"condition": "end with"} for node in file_rule)
    assert [node.text for node in registry_rule] == [
        "\\CurrentVersion\\Run", "\\CurrentVersion\\RunOnce", "\\Services\\"
    ]
    assert all(node.tag == "TargetObject" for node in registry_rule)
    assert all(node.attrib == {"condition": "contains"} for node in registry_rule)
