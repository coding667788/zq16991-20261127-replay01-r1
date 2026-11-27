from __future__ import annotations

import unittest

from taskisolation.errors import InputError
from taskisolation.model import load_model


class InputLimitTests(unittest.TestCase):
    def doc(self, executors, objects):
        return {
            "executors": [
                {"id": f"e{i}", "entry": "end", "nodes": {"end": {"op": "terminate"}}}
                for i in range(executors)
            ],
            "objects": [{"id": f"o{i}"} for i in range(objects)],
        }

    def test_four_executors_and_twelve_objects_accepted(self):
        model = load_model(self.doc(4, 12))
        self.assertEqual(len(model.executors), 4)
        self.assertEqual(len(model.objects), 12)

    def test_five_executors_rejected(self):
        with self.assertRaises(InputError):
            load_model(self.doc(5, 1))

    def test_thirteen_objects_rejected(self):
        with self.assertRaises(InputError):
            load_model(self.doc(2, 13))


if __name__ == "__main__":
    unittest.main()
