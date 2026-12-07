import json
import os
import tempfile


def write_atomic(path, data, *, text=False):
    with tempfile.NamedTemporaryFile(
        mode='w', encoding='utf-8', dir=os.path.dirname(path), delete=False
    ) as output:
        try:
            if text:
                output.write(data)
            else:
                json.dump(data, output)
            output.flush()
            os.fsync(output.fileno())
            output.close()
            os.replace(output.name, path)
        finally:
            if os.path.exists(output.name):
                os.unlink(output.name)
