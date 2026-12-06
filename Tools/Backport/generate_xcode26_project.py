#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Backport RecognizeMe.xcodeproj from the Xcode 27 JSON bundle format to a classic
project.pbxproj that Xcode 26.3 can open and build.

The spec (RecognizeMe.xcodeproj/project.xcproj) stays the single source of truth for
everything that is configuration rather than layout: build settings of the project and of
both targets, the shell script phases with their declared inputs/outputs, the localization
list, the Sparkle package requirement and the target identifiers. Only the file layout --
which files belong to which target, and how they are grouped -- is derived from the working
tree, because that is the part the JSON "folder" membership encoded implicitly.

Usage: python3 Tools/Backport/generate_xcode26_project.py [--check]
"""

import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROJ_DIR = os.path.join(ROOT, "RecognizeMe.xcodeproj")
SPEC_PATH = os.path.join(PROJ_DIR, "project.xcproj")
PBXPROJ_PATH = os.path.join(PROJ_DIR, "project.pbxproj")

SOURCE_DIRS_APP = ("RecognizeMe", "RecognizeMeShared")
SOURCE_DIRS_PREFPANE = ("RecognizeMeSettings", "RecognizeMeShared")

# Resources are declared per target, mirroring the membership the JSON spec expressed with
# "target-membership": [ "RecognizeMe/resources" ] entries.
APP_RESOURCES = (
    ("RecognizeMe/Assets.xcassets", "folder.assetcatalog"),
    ("RecognizeMe/InfoPlist.xcstrings", "file.xcstrings"),
    ("RecognizeMeShared/Localizable.xcstrings", "file.xcstrings"),
    ("Resources/faceAnimation_03.ca", "folder"),
    ("Resources/LockScreenCA", "folder"),
    ("Resources/Sounds", "folder"),
    ("Resources/Models", "folder"),
    ("Resources/Licenses", "folder"),
    ("Models/AntiSpoofLiveness/AntiSpoofLiveness.mlpackage", "folder.mlpackage"),
    ("Models/AntiSpoofLiveness/manifest.json", "text.json"),
)
PREFPANE_RESOURCES = (
    ("RecognizeMeSettings/Resources/RecognizeMePrefPane.icns", "image.icns"),
    ("RecognizeMeShared/Localizable.xcstrings", "file.xcstrings"),
    ("Models/AntiSpoofLiveness/manifest.json", "text.json"),
)

TRAILING_COMMA = re.compile(r",(\s*[}\]])")
BARE = re.compile(r"[A-Za-z0-9_./]+")
CONFIG_SUFFIX = re.compile(r"^(.*)\[config=(\w+)\]$")


def load_spec():
    with open(SPEC_PATH, encoding="utf-8") as handle:
        text = handle.read()
    return json.loads(TRAILING_COMMA.sub(r"\1", text))


def uid(*parts):
    """Stable 24-hex object identifier, so regenerating does not churn the project file."""
    digest = hashlib.md5("|".join(str(part) for part in parts).encode("utf-8")).hexdigest()
    return digest[:24].upper()


def quote(value):
    """Quote a value the way project.pbxproj expects it."""
    text = str(value)
    if BARE.fullmatch(text):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return '"' + escaped + '"'


def render_value(value):
    if isinstance(value, list):
        if not value:
            return "()"
        items = "".join("\n\t\t\t\t" + quote(item) + "," for item in value)
        return "(" + items + "\n\t\t\t)"
    return quote(value)


def split_settings(settings):
    """Split "KEY[config=Debug]" overrides out of the shared settings, as the spec stores them."""
    shared = {}
    overrides = {"Debug": {}, "Release": {}}
    for key, value in settings.items():
        match = CONFIG_SUFFIX.match(key)
        if match:
            overrides.setdefault(match.group(2), {})[match.group(1)] = value
        else:
            shared[key] = value
    return {config: {**shared, **extra} for config, extra in overrides.items()}


def swift_files(*directories):
    found = []
    for directory in directories:
        for base, _subdirs, names in os.walk(os.path.join(ROOT, directory)):
            for name in sorted(names):
                if name.endswith(".swift"):
                    found.append(os.path.relpath(os.path.join(base, name), ROOT).replace(os.sep, "/"))
    return sorted(set(found))


# Local signing identity available on this machine; the fork's upstream team identifier is not.
TEAM_IDENTIFIER = "J67932R8V9"


class Raw:
    """Pre-rendered pbxproj text, inserted without quoting."""

    def __init__(self, text):
        self.text = text


class Project:
    def __init__(self):
        self.objects = {}

    def add(self, isa, oid, comment, fields):
        body = ["\t\t%s /* %s */ = {\n" % (oid, comment), "\t\t\tisa = %s;\n" % isa]
        for key, value in fields:
            rendered = value.text if isinstance(value, Raw) else render_value(value)
            body.append("\t\t\t%s = %s;\n" % (key, rendered))
        body.append("\t\t};\n")
        self.objects.setdefault(isa, []).append("".join(body))

    def render(self, root_id):
        chunks = ["// !$*UTF8*$!\n{\n", "\tarchiveVersion = 1;\n", "\tclasses = {\n\t};\n", "\tobjectVersion = 56;\n", "\tobjects = {\n"]
        for isa in sorted(self.objects):
            chunks.append("\n/* Begin %s section */\n" % isa)
            chunks.extend(sorted(self.objects[isa], key=lambda text: text.split(" /* ", 1)[0]))
            chunks.append("/* End %s section */\n" % isa)
        chunks.append("\t};\n")
        chunks.append("\trootObject = %s /* Project object */;\n" % root_id)
        chunks.append("}\n")
        return "".join(chunks)


def ref_list(entries):
    """Render a list of object references with their display comments."""
    if not entries:
        return Raw("()")
    items = "".join("\n\t\t\t\t%s /* %s */," % (oid, comment) for oid, comment in entries)
    return Raw("(" + items + "\n\t\t\t)")


def base_name(path):
    return path.rsplit("/", 1)[-1]


def build_tree(paths):
    tree = {}
    for path in paths:
        parts = path.split("/")
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node.setdefault("", []).append(path)
    return tree


def emit_group(project, tree, prefix):
    """Emit nested PBXGroup objects mirroring the on-disk directories; returns child refs."""
    children = []
    for key in sorted(tree):
        if key == "":
            continue
        path = "%s/%s" % (prefix, key) if prefix else key
        node = tree[key]
        group_id = uid("group", path)
        kids = emit_group(project, node, path)
        project.add("PBXGroup", group_id, key, [
            ("children", ref_list(kids)),
            ("name", key),
            ("sourceTree", Raw('"<group>"')),
        ])
        children.append((group_id, key))
    for path in sorted(tree.get("", [])):
        children.append((uid("fileref", path), base_name(path)))
    return children


def render_settings(settings):
    items = "".join("\n\t\t\t\t%s = %s;" % (key, render_value(value)) for key, value in sorted(settings.items()))
    return Raw("{" + items + "\n\t\t\t}")


def main():
    spec = load_spec()
    target_specs = {target["name"]: target for target in spec["targets"]}
    app_spec = target_specs["RecognizeMe"]
    prefs_spec = target_specs["RecognizeMeSettings"]

    app_sources = swift_files(*SOURCE_DIRS_APP)
    prefs_sources = swift_files(*SOURCE_DIRS_PREFPANE)

    plain_refs = {
        "RecognizeMe/RecognizeMe.entitlements": "text.plist.entitlements",
        "Packaging/RecognizeMe-Info.plist": "text.plist.xml",
        "Packaging/RecognizeMeSettings-Info.plist": "text.plist.xml",
    }

    file_types = {path: "sourcecode.swift" for path in app_sources + prefs_sources}
    for path, file_type in APP_RESOURCES + PREFPANE_RESOURCES:
        file_types[path] = file_type
    file_types.update(plain_refs)

    missing = [path for path in file_types if not os.path.exists(os.path.join(ROOT, path))]
    if missing:
        raise SystemExit("missing files referenced by the project:\n  " + "\n  ".join(sorted(missing)))

    project = Project()

    for path, file_type in sorted(file_types.items()):
        project.add("PBXFileReference", uid("fileref", path), base_name(path), [
            ("lastKnownFileType", file_type),
            ("name", base_name(path)),
            ("path", path),
            ("sourceTree", "SOURCE_ROOT"),
        ])

    main_children = emit_group(project, build_tree(sorted(file_types)), "")

    products = []
    product_specs = (
        ("RecognizeMe.app", "wrapper.application", "RecognizeMe"),
        ("RecognizeMe.prefPane", "wrapper.cfbundle", "RecognizeMe"),
    )
    for product_name, file_type, _ in product_specs:
        product_id = uid("fileref", "PRODUCT:" + product_name)
        products.append((product_id, product_name))
        project.add("PBXFileReference", product_id, product_name, [
            ("explicitFileType", file_type),
            ("includeInIndex", "0"),
            ("path", product_name),
            ("sourceTree", "BUILT_PRODUCTS_DIR"),
        ])
    products_group = uid("group", "PRODUCTS")
    project.add("PBXGroup", products_group, "Products", [
        ("children", ref_list(products)),
        ("name", "Products"),
        ("sourceTree", Raw('"<group>"')),
    ])
    main_group = uid("group", "MAIN")
    project.add("PBXGroup", main_group, "Main", [
        ("children", ref_list(main_children + [(products_group, "Products")])),
        ("sourceTree", Raw('"<group>"')),
    ])

    def make_files_phase(isa, target_name, kind, entries, comment):
        phase_id = uid("phase", target_name, kind)
        refs = []
        for path in entries:
            build_id = uid("buildfile", path, target_name, kind)
            refs.append((build_id, "%s in %s" % (base_name(path), comment)))
            project.add("PBXBuildFile", build_id, "%s in %s" % (base_name(path), comment), [
                ("fileRef", Raw("%s /* %s */" % (uid("fileref", path), base_name(path)))),
            ])
        project.add(isa, phase_id, comment, [
            ("buildActionMask", "2147483647"),
            ("files", ref_list(refs)),
            ("runOnlyForDeploymentPostprocessing", "0"),
        ])
        return phase_id

    def make_script_phase(target_name, entry):
        phase_id = uid("phase", target_name, entry["name"])
        project.add("PBXShellScriptBuildPhase", phase_id, entry["name"], [
            ("buildActionMask", "2147483647"),
            ("files", ref_list([])),
            ("inputPaths", entry.get("input-paths", [])),
            ("outputPaths", entry.get("output-paths", [])),
            ("runOnlyForDeploymentPostprocessing", "0"),
            ("shellPath", entry.get("shell", "/bin/sh")),
            ("shellScript", entry.get("script", "")),
        ])
        return phase_id

    sparkle_version = spec["packages"][0]["version"]["up-to-next-major-version"]
    package_id = uid("package", "Sparkle")
    project.add("XCRemoteSwiftPackageReference", package_id, 'XCRemoteSwiftPackageReference "Sparkle"', [
        ("repositoryURL", "https://github.com/sparkle-project/Sparkle"),
        ("requirement", Raw("{\n\t\t\t\tkind = upToNextMajorVersion;\n\t\t\t\tminimumVersion = %s;\n\t\t\t}" % quote(sparkle_version))),
    ])
    product_dependency = uid("spp", "Sparkle")
    project.add("XCSwiftPackageProductDependency", product_dependency, "Sparkle", [
        ("package", Raw("%s /* XCRemoteSwiftPackageReference \"Sparkle\" */" % package_id)),
        ("productName", "Sparkle"),
    ])

    def make_target(target_spec, sources, resources, product_name, product_type, links_sparkle):
        name = target_spec["name"]
        sources_phase = make_files_phase("PBXSourcesBuildPhase", name, "sources", sources, "Sources")
        resources_phase = make_files_phase("PBXResourcesBuildPhase", name, "resources", resources, "Resources")
        framework_refs = []
        if links_sparkle:
            build_id = uid("buildfile", product_name, "sparkle")
            framework_refs.append((build_id, "Sparkle in Frameworks"))
            project.add("PBXBuildFile", build_id, "Sparkle in Frameworks", [
                ("productRef", Raw("%s /* Sparkle */" % product_dependency)),
            ])
        frameworks_phase = uid("phase", name, "frameworks")
        project.add("PBXFrameworksBuildPhase", frameworks_phase, "Frameworks", [
            ("buildActionMask", "2147483647"),
            ("files", ref_list(framework_refs)),
            ("runOnlyForDeploymentPostprocessing", "0"),
        ])
        phase_map = {
            "compile-sources": sources_phase,
            "frameworks": frameworks_phase,
            "resources": resources_phase,
        }
        phases = []
        for entry in target_spec["build-phases"]:
            if isinstance(entry, str):
                phases.append((phase_map[entry], {"compile-sources": "Sources", "frameworks": "Frameworks", "resources": "Resources"}[entry]))
            else:
                phases.append((make_script_phase(name, entry), entry["name"]))
        settings = split_settings(target_spec.get("build-settings", {}))
        for config in settings:
            settings[config]["DEVELOPMENT_TEAM"] = TEAM_IDENTIFIER
        config_list = make_configurations(name, settings)
        target_id = target_spec["id"]
        project.add("PBXNativeTarget", target_id, name, [
            ("buildConfigurationList", Raw("%s /* Build configuration list for PBXNativeTarget \"%s\" */" % (config_list, name))),
            ("buildPhases", ref_list(phases)),
            ("buildRules", ref_list([])),
            ("dependencies", ref_list([])),
            ("name", name),
            ("packageProductDependencies", ref_list([(product_dependency, "Sparkle")] if links_sparkle else [])),
            ("productName", name),
            ("productReference", Raw("%s /* %s */" % (uid("fileref", "PRODUCT:" + product_name), product_name))),
            ("productType", product_type),
        ])
        return target_id

    def make_configurations(owner, settings_by_config):
        config_ids = []
        for config in ("Debug", "Release"):
            config_id = uid("config", owner, config)
            config_ids.append((config_id, config))
            project.add("XCBuildConfiguration", config_id, config, [
                ("buildSettings", render_settings(settings_by_config.get(config, {}))),
                ("name", config),
            ])
        list_id = uid("configlist", owner)
        project.add("XCConfigurationList", list_id, 'Build configuration list for %s' % owner, [
            ("buildConfigurations", ref_list(config_ids)),
            ("defaultConfigurationIsVisible", "0"),
            ("defaultConfigurationName", "Release"),
        ])
        return list_id

    app_target = make_target(app_spec, app_sources, [path for path, _ in APP_RESOURCES],
                             "RecognizeMe.app", "com.apple.product-type.application", True)
    prefs_target = make_target(prefs_spec, prefs_sources, [path for path, _ in PREFPANE_RESOURCES],
                               "RecognizeMe.prefPane", "com.apple.product-type.bundle", False)

    project_settings = split_settings(spec["build-settings"])
    for config in project_settings:
        project_settings[config]["DEVELOPMENT_TEAM"] = TEAM_IDENTIFIER
    project_config_list = make_configurations("project", project_settings)

    regions = ["en", "Base"] + [region for region in spec["localizations"]["supported"] if region != "en"]
    target_attributes = "".join(
        "\n\t\t\t\t\t%s = {\n\t\t\t\t\t\tCreatedOnToolsVersion = 26.0;\n\t\t\t\t\t\tProvisioningStyle = Automatic;\n\t\t\t\t\t};" % target_id
        for target_id in (app_target, prefs_target)
    )
    attributes = Raw("{\n\t\t\t\tBuildIndependentTargetsInParallel = 1;\n\t\t\t\tLastUpgradeCheck = 2630;\n"
                     "\t\t\t\tTargetAttributes = {%s\n\t\t\t\t};\n\t\t\t}" % target_attributes)

    project_id = uid("project", "RecognizeMe")
    project.add("PBXProject", project_id, "Project object", [
        ("attributes", attributes),
        ("buildConfigurationList", Raw("%s /* Build configuration list for PBXProject \"RecognizeMe\" */" % project_config_list)),
        ("compatibilityVersion", "Xcode 14.0"),
        ("developmentRegion", "en"),
        ("hasScannedForEncodings", "0"),
        ("knownRegions", regions),
        ("mainGroup", Raw("%s /* Main */" % main_group)),
        ("packageReferences", ref_list([(package_id, 'XCRemoteSwiftPackageReference "Sparkle"')])),
        ("productRefGroup", Raw("%s /* Products */" % products_group)),
        ("projectDirPath", ""),
        ("projectRoot", ""),
        ("targets", ref_list([(app_target, app_spec["name"]), (prefs_target, prefs_spec["name"])])),
    ])

    text = project.render(project_id)

    if "--check" in sys.argv:
        try:
            with open(PBXPROJ_PATH, encoding="utf-8") as handle:
                current = handle.read()
        except FileNotFoundError:
            current = ""
        if current == text:
            print("project.pbxproj is up to date")
            return 0
        print("project.pbxproj is out of date")
        return 1

    with open(PBXPROJ_PATH, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote %s (%d bytes, %d app sources, %d prefpane sources)"
          % (os.path.relpath(PBXPROJ_PATH, ROOT), len(text), len(app_sources), len(prefs_sources)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

