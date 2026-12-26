#!/usr/bin/env python3
"""Check the checked-in Xcode project's syntax and local object references."""
import pathlib, plistlib, re, xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parents[1]
text = (root / 'GhidraIOS.xcodeproj/project.pbxproj').read_text()
pattern = re.compile(r'\s+|/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|[{}()=;,]|[^\s{}()=;,]+', re.S)
tokens = [m.group() for m in pattern.finditer(text) if not m.group().isspace() and not m.group().startswith(('/*', '//'))]
pos = 0

def pop(expected=None):
    global pos
    assert pos < len(tokens), 'unexpected end of project'
    tok = tokens[pos]; pos += 1
    if expected is not None: assert tok == expected, f'expected {expected!r}, got {tok!r}'
    return tok

def parse():
    tok = pop()
    if tok == '{':
        result = {}
        while tokens[pos] != '}':
            key = pop().strip('"'); pop('='); result[key] = parse(); pop(';')
        pop('}'); return result
    if tok == '(':
        result = []
        while tokens[pos] != ')':
            result.append(parse())
            if tokens[pos] == ',': pop(',')
            else: assert tokens[pos] == ')', 'expected comma or closing parenthesis'
        pop(')'); return result
    assert tok not in ('}', ')', '=', ';', ',')
    return tok[1:-1] if tok.startswith('"') else tok

project = parse()
assert pos == len(tokens)
objects = project['objects']
assert project['rootObject'] in objects
is_id = re.compile(r'^[A-F0-9]{24}$').fullmatch

def walk(value):
    if isinstance(value, dict):
        for v in value.values(): walk(v)
    elif isinstance(value, list):
        for v in value: walk(v)
    elif isinstance(value, str) and is_id(value):
        assert value in objects, f'missing object: {value}'
walk(project)

source_names = {'GhidraIOSApp.swift', 'RootView.swift', 'Models.swift', 'AnalysisService.swift', 'MachO.cpp'}
source_build = [o['fileRef'] for o in objects.values() if o.get('isa') == 'PBXBuildFile' and 'fileRef' in o]
assert {objects[ref].get('path') for ref in source_build} == source_names
for name in source_names | {'CoreBridge.h'}: assert (root / 'GhidraIOS' / name).is_file(), name
products = {o['productName'] for o in objects.values() if o.get('isa') == 'XCSwiftPackageProductDependency'}
assert products == {'Capstone', 'ZIPFoundation'}
ET.parse(root / 'GhidraIOS.xcodeproj/xcshareddata/xcschemes/GhidraIOS.xcscheme')
with (root / 'GhidraIOS/Info.plist').open('rb') as f:
    info = plistlib.load(f)
assert info.get('UIFileSharingEnabled') is True
assert info.get('LSSupportsOpeningDocumentsInPlace') is True
for obj in objects.values():
    if obj.get('isa') == 'XCBuildConfiguration' and obj.get('name') in ('Debug', 'Release'):
        settings = obj.get('buildSettings', {})
        if settings.get('PRODUCT_BUNDLE_IDENTIFIER'):
            assert settings.get('INFOPLIST_FILE') == 'GhidraIOS/Info.plist'
print(f'PASS: project syntax, {len(objects)} object references, sources, packages and shared scheme')
