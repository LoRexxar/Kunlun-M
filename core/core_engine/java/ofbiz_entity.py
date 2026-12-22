# -*- coding: utf-8 -*-
"""OFBiz request-bound writable-entity discovery (Fix 202, CVE-2026-133731).

An OFBiz ``entity-auto`` service maps request parameters onto entity
fields by NAME (EntityAutoService builds a GenericValue from the service
context and delegator.create/update's it), so a GenericValue read back
from an entity query carries attacker-set values — but ONLY when some
controller request actually invokes that service (the request parameter
store is the write path; services no request ever reaches are dead
management plumbing, not an attacker-settable store).  This module
joins three XML facts:

  1. ``servicedef/*.xml``      ``<service engine="entity-auto"
                                invoke="create|update"
                                default-entity-name="E">`` → that service
                                name writes entity E
  2. ``WEB-INF/controller.xml`` ``<request-map><event type="service"
                                invoke="S">`` → S is request-bound
  3. ``entitydef/*.xml``       ``<entity entity-name="E"><field
                                name="f">`` → field names of E

Return ``{entity_name: set(field_names)}`` for entities whose entity-auto
create/update service is bound to a controller request.  The analyzer
gates GenericValue query-return sources on this map
(GraphAnalyzer._ofbiz_entity_query_return_source).  OFBiz absent or no
matching XML anywhere ⇒ empty map ⇒ zero effect (same shape as the
Fix 172 MyBatis mapper discovery).
"""

import os
import xml.etree.ElementTree as ET

_SKIP_DIRS = frozenset(('.git', '.svn', '.hg', '.idea', 'node_modules',
                        'target', 'build', 'out', 'dist', '__pycache__'))
_MAX_XML_BYTES = 8 * 1024 * 1024


def _local(tag):
    return tag.rsplit('}', 1)[-1] if tag else ''


def _iter_local(root):
    """Yield (localname, element) pairs, namespace-agnostic (controller.xml
    files carry the ofbiz Site-Conf namespace)."""
    for el in root.iter():
        yield _local(el.tag), el


def discover_ofbiz_writable_entities(project_dir):
    """{entity_name: set(field_names)} for request-bound entity-auto
    create/update entities; {} when the target is not OFBiz."""
    svc_entity = {}       # service name -> entity name
    entity_fields = {}    # entity name -> set(field names)
    bound_services = set()

    for root, dirs, files in os.walk(project_dir or ''):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for f in files:
            if not f.endswith('.xml'):
                continue
            path = os.path.join(root, f)
            try:
                if os.path.getsize(path) > _MAX_XML_BYTES:
                    continue
                xroot = ET.parse(path).getroot()
            except Exception:
                continue
            rtag = _local(xroot.tag)
            if rtag == 'services':
                for tag, el in _iter_local(xroot):
                    if tag != 'service':
                        continue
                    if el.get('engine') != 'entity-auto':
                        continue
                    if el.get('invoke') not in ('create', 'update'):
                        continue
                    ent = el.get('default-entity-name') or el.get('entity-name')
                    name = el.get('name') or ''
                    if ent and name:
                        svc_entity.setdefault(name, ent)
            elif rtag == 'site-conf':
                for tag, rm in _iter_local(xroot):
                    if tag != 'request-map':
                        continue
                    for tag2, ev in _iter_local(rm):
                        if tag2 == 'event' and ev.get('type') == 'service':
                            name = ev.get('invoke')
                            if name:
                                bound_services.add(name)
            elif rtag in ('entities', 'entitymodel', 'entitymodel-core'):
                cur_entity = None
                for tag, el in _iter_local(xroot):
                    if tag == 'entity':
                        cur_entity = el.get('entity-name')
                        if cur_entity:
                            entity_fields.setdefault(cur_entity, set())
                    elif tag == 'field' and cur_entity is not None:
                        fname = el.get('name')
                        if fname:
                            entity_fields[cur_entity].add(fname)

    writable = {}
    for svc_name, ent in svc_entity.items():
        if svc_name in bound_services:
            writable.setdefault(ent, entity_fields.get(ent, set()))
    return writable
