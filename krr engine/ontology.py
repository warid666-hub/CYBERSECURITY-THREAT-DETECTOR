"""
Domain Ontology & Semantic Knowledge Graph representation.

Provides formal class hierarchies (is-a / rdfs:subClassOf), object properties
(with inverseOf and transitive closure), instance typing with inheritance,
and RDF/Turtle serialization for inspection.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Triple:
    """An RDF-style semantic triple (subject, predicate, object)."""
    subject: str
    predicate: str
    object: str
    inferred: bool = False
    rule_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "predicate": self.predicate,
            "object": self.object,
            "inferred": self.inferred,
            "rule_id": self.rule_id,
        }


@dataclass
class ClassNode:
    """An ontology concept/class in the TBox (Terminological Box)."""
    id: str
    label: str
    parent_id: str | None
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "parent_id": self.parent_id,
            "description": self.description,
        }


@dataclass
class PropertyDef:
    """An ontology object property definition."""
    id: str
    label: str
    domain: str
    range_: str
    inverse_of: str | None = None
    transitive: bool = False
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "domain": self.domain,
            "range": self.range_,
            "inverse_of": self.inverse_of,
            "transitive": self.transitive,
            "description": self.description,
        }


@dataclass
class Entity:
    """An individual/instance in the ABox (Assertional Box)."""
    id: str
    label: str
    class_id: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "class_id": self.class_id,
            "attributes": dict(self.attributes),
        }


class Ontology:
    """
    Formal TBox + ABox Ontology & Semantic Graph Engine.
    Supports subsumption reasoning (subClassOf), type inheritance,
    and inverse/transitive property materialization.
    """

    def __init__(self, namespace: str = "http://krr.cyber.edu/ontology#") -> None:
        self.namespace = namespace
        self.classes: dict[str, ClassNode] = {}
        self.properties: dict[str, PropertyDef] = {}
        self.entities: dict[str, Entity] = {}
        self.triples: list[Triple] = []
        self._triple_index: set[tuple[str, str, str]] = set()

    def add_class(self, class_id: str, label: str, parent_id: str | None = None, description: str = "") -> None:
        self.classes[class_id] = ClassNode(
            id=class_id,
            label=label,
            parent_id=parent_id,
            description=description,
        )
        if parent_id:
            self.add_triple(class_id, "subClassOf", parent_id)

    def add_property(
        self,
        prop_id: str,
        label: str,
        domain: str,
        range_: str,
        inverse_of: str | None = None,
        transitive: bool = False,
        description: str = "",
    ) -> None:
        self.properties[prop_id] = PropertyDef(
            id=prop_id,
            label=label,
            domain=domain,
            range_=range_,
            inverse_of=inverse_of,
            transitive=transitive,
            description=description,
        )

    def add_entity(
        self,
        entity_id: str,
        label: str,
        class_id: str,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        if class_id not in self.classes:
            raise ValueError(f"Unknown ontology class '{class_id}' for entity '{entity_id}'")
        self.entities[entity_id] = Entity(
            id=entity_id,
            label=label,
            class_id=class_id,
            attributes=dict(attributes or {}),
        )
        self.add_triple(entity_id, "instanceOf", class_id)

    def add_triple(
        self,
        subject: str,
        predicate: str,
        obj: str,
        inferred: bool = False,
        rule_id: str | None = None,
    ) -> bool:
        key = (subject, predicate, obj)
        if key in self._triple_index:
            return False
        self._triple_index.add(key)
        self.triples.append(Triple(subject, predicate, obj, inferred=inferred, rule_id=rule_id))
        return True

    def get_ancestors(self, class_id: str) -> list[str]:
        """Return ordered list of all ancestor classes (including class_id itself)."""
        ancestors: list[str] = []
        visited: set[str] = set()
        curr: str | None = class_id
        while curr and curr in self.classes and curr not in visited:
            visited.add(curr)
            ancestors.append(curr)
            curr = self.classes[curr].parent_id
        return ancestors

    def is_subclass_of(self, sub_cls: str, super_cls: str) -> bool:
        """TBox subsumption check: sub_cls ⊑ super_cls."""
        return super_cls in self.get_ancestors(sub_cls)

    def is_instance_of(self, entity_id: str, class_id: str) -> bool:
        """ABox + TBox check: entity_id ∈ class_id via class inheritance."""
        entity = self.entities.get(entity_id)
        if not entity:
            return False
        return self.is_subclass_of(entity.class_id, class_id)

    def query(
        self,
        subject: str | None = None,
        predicate: str | None = None,
        obj: str | None = None,
    ) -> list[Triple]:
        """Pattern-match triples in the knowledge graph."""
        results = []
        for t in self.triples:
            if subject is not None and t.subject != subject:
                continue
            if predicate is not None and t.predicate != predicate:
                continue
            if obj is not None and t.object != obj:
                continue
            results.append(t)
        return results

    def materialize_tbox_and_inverse(self) -> list[Triple]:
        """
        Compute ontological closure over:
        1) Transitive subClassOf axioms
        2) Class membership inheritance (instanceOf)
        3) Inverse object properties (inverseOf)
        4) Transitive object properties (e.g., precedes)
        Returns list of newly materialized triples.
        """
        added: list[Triple] = []

        # 1. Transitive subClassOf
        for cls_id in list(self.classes.keys()):
            for anc in self.get_ancestors(cls_id):
                if anc != cls_id:
                    if self.add_triple(cls_id, "subClassOf", anc, inferred=True, rule_id="ONT-SUBSUMPTION"):
                        added.append(self.triples[-1])

        # 2. Inherited instanceOf
        for ent_id, ent in self.entities.items():
            for anc in self.get_ancestors(ent.class_id):
                if anc != ent.class_id:
                    if self.add_triple(ent_id, "instanceOf", anc, inferred=True, rule_id="ONT-INHERITANCE"):
                        added.append(self.triples[-1])

        # 3 & 4. Inverse & transitive properties (fixpoint)
        changed = True
        while changed:
            changed = False
            snapshot = list(self.triples)
            for t in snapshot:
                prop = self.properties.get(t.predicate)
                if prop and prop.inverse_of:
                    if self.add_triple(t.object, prop.inverse_of, t.subject, inferred=True, rule_id="ONT-INVERSE"):
                        added.append(self.triples[-1])
                        changed = True
                if prop and prop.transitive:
                    for t2 in snapshot:
                        if t2.predicate == t.predicate and t.object == t2.subject and t.subject != t2.object:
                            if self.add_triple(t.subject, t.predicate, t2.object, inferred=True, rule_id="ONT-TRANSITIVE"):
                                added.append(self.triples[-1])
                                changed = True
        return added

    def get_class_tree(self) -> list[dict[str, Any]]:
        """Return hierarchical tree structure of ontology classes."""
        children_map: dict[str | None, list[ClassNode]] = {}
        for cls in self.classes.values():
            children_map.setdefault(cls.parent_id, []).append(cls)

        def build_node(cls: ClassNode) -> dict[str, Any]:
            members = [e.id for e in self.entities.values() if e.class_id == cls.id]
            return {
                "id": cls.id,
                "label": cls.label,
                "description": cls.description,
                "direct_instances": members,
                "children": [build_node(c) for c in children_map.get(cls.id, [])],
            }

        return [build_node(root) for root in children_map.get(None, [])]

    def to_turtle(self) -> str:
        """Serialize the ontology TBox and ABox into valid RDF/Turtle syntax."""
        lines = [
            f"@prefix cyber: <{self.namespace}> .",
            "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .",
            "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .",
            "@prefix owl: <http://www.w3.org/2002/07/owl#> .",
            "",
            "# === TBox: Classes ===",
        ]
        for cls in self.classes.values():
            safe_desc = cls.description.replace('"', '\\"')
            lines.append(f'cyber:{cls.id} a owl:Class ;')
            lines.append(f'    rdfs:label "{cls.label}" ;')
            if cls.parent_id:
                lines.append(f'    rdfs:subClassOf cyber:{cls.parent_id} ;')
            lines.append(f'    rdfs:comment "{safe_desc}" .')
        lines.append("")
        lines.append("# === TBox: Object Properties ===")
        for prop in self.properties.values():
            lines.append(f"cyber:{prop.id} a owl:ObjectProperty ;")
            lines.append(f'    rdfs:label "{prop.label}" ;')
            lines.append(f"    rdfs:domain cyber:{prop.domain} ;")
            if prop.inverse_of:
                lines.append(f"    owl:inverseOf cyber:{prop.inverse_of} ;")
            lines.append(f"    rdfs:range cyber:{prop.range_} .")
        lines.append("")
        lines.append("# === ABox: Individuals ===")
        for ent in self.entities.values():
            safe_lbl = ent.label.replace('"', '\\"')
            lines.append(f'cyber:{ent.id} a cyber:{ent.class_id} ; rdfs:label "{safe_lbl}" .')
        lines.append("")
        lines.append("# === Semantic Relations ===")
        for t in self.triples:
            if t.predicate in ("subClassOf", "instanceOf"):
                continue
            tag = " # [inferred]" if t.inferred else ""
            lines.append(f"cyber:{t.subject} cyber:{t.predicate} cyber:{t.object} .{tag}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "class_count": len(self.classes),
            "property_count": len(self.properties),
            "entity_count": len(self.entities),
            "triple_count": len(self.triples),
            "class_tree": self.get_class_tree(),
            "classes": [c.to_dict() for c in self.classes.values()],
            "properties": [p.to_dict() for p in self.properties.values()],
            "entities": [e.to_dict() for e in self.entities.values()],
            "triples": [t.to_dict() for t in self.triples],
        }
