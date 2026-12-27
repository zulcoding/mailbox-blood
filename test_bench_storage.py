import unittest
from unittest.mock import Mock, patch

import bench_storage


class StorageBenchTests(unittest.TestCase):
    def test_tool_error_not_sampled(self):
        for reply in (b'{"jsonrpc":"2.0","id":1,"result":{"isError":true}}',
                      b'{"jsonrpc":"2.0","id":1,"error":{"code":-32603}}'):
            with self.subTest(reply=reply), patch(
                    "bench_storage.http.client.HTTPConnection") as connection:
                client = connection.return_value
                client.getresponse.return_value = Mock(
                    status=200, **{"read.return_value": reply})
                with self.assertRaisesRegex(RuntimeError, "unsuccessful tool reply"):
                    bench_storage.call(0, "list", {})
                client.close.assert_called_once()

    def test_worker_failure_propagates_even_with_other_samples(self):
        with patch("bench_storage.call", side_effect=[OSError("broken"), 1.0]):
            with self.assertRaisesRegex(OSError, "broken"):
                bench_storage.bench(0, "list", concurrency=2, n=2)

    def test_remainder_is_measured(self):
        with patch("bench_storage.call", return_value=1.0) as call:
            cell = bench_storage.bench(0, "list", concurrency=3, n=7)
            self.assertEqual(call.call_count, 7)
            self.assertEqual(cell["n"], 7)


if __name__ == "__main__":
    unittest.main()
