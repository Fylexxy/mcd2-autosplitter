import unittest
from pathlib import Path, PureWindowsPath
from xml.etree import ElementTree

REPO = Path(__file__).resolve().parents[1]


class LiveSplitDateienTest(unittest.TestCase):
    def test_layout_verweist_auf_vorhandenes_asl_skript(self):
        layout = ElementTree.parse(REPO / "MCD2.lsl")
        self.assertEqual(layout.getroot().tag, "Layout")
        skriptpfad = PureWindowsPath(layout.findtext(".//ScriptPath"))
        self.assertEqual(skriptpfad.parent, PureWindowsPath("Components"))
        self.assertTrue((REPO / skriptpfad.name).is_file())

    def test_split_datei_gehoert_zum_spiel_und_zur_kategorie(self):
        lauf = ElementTree.parse(REPO / "MCD2 Any%.lss")
        self.assertEqual(lauf.findtext("GameName"), "Minecraft Dungeons II")
        self.assertEqual(lauf.findtext("CategoryName"), "Any%")

    def test_split_datei_enthaelt_benannte_abschnitte(self):
        lauf = ElementTree.parse(REPO / "MCD2 Any%.lss")
        namen = [segment.findtext("Name", "").strip() for segment in lauf.findall("Segments/Segment")]
        self.assertGreater(len(namen), 1)
        self.assertTrue(all(namen))

    def test_skript_hat_die_erwarteten_livesplit_einstiege(self):
        skript = (REPO / "MinecraftDungeonsII.asl").read_text(encoding="utf-8-sig")
        for einstieg in ("startup", "init", "start", "split", "isLoading", "reset"):
            with self.subTest(einstieg=einstieg):
                self.assertRegex(skript, rf"(?m)^{einstieg}\s*\{{")
