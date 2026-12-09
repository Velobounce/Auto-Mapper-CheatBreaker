"""Build the portable Windows package for MapperCB."""
from __future__ import annotations
import argparse
import io
import pathlib
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PYTHON_URL = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'
FILES = ('mappercb.py', 'identificar.py',
         'referencias/minecraft-1.8.9/classes.csv',
         'referencias/minecraft-1.8.9/methods.csv')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--python-zip', type=pathlib.Path, help='arquivo Python portátil já baixado')
    parser.add_argument('--output', type=pathlib.Path, default=ROOT/'release'/'MapperCB-v1.1.0.zip')
    args = parser.parse_args()
    if args.python_zip:
        data = args.python_zip.read_bytes()
    else:
        with urllib.request.urlopen(PYTHON_URL, timeout=60) as response:
            data = response.read(30_000_001)
    if len(data) > 30_000_000:
        raise ValueError('Arquivo Python portátil excede o tamanho esperado')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as runtime, zipfile.ZipFile(args.output, 'w', zipfile.ZIP_DEFLATED) as package:
        launcher = ROOT/'Mapper.cmd'
        if not launcher.is_file():
            launcher = ROOT/'Executar-MapperCB.cmd'
        package.write(launcher, 'Mapper.cmd')
        for file in FILES:
            package.write(ROOT/file, file)
        for member in runtime.infolist():
            path = pathlib.PurePosixPath(member.filename)
            if path.is_absolute() or '..' in path.parts or not path.parts:
                raise ValueError('Caminho inválido no arquivo Python portátil')
            if not member.is_dir():
                content = runtime.read(member)
                if str(path) == 'python312._pth':
                    content = content.rstrip(b'\r\n') + b'\r\n..\r\n'
                package.writestr('runtime/'+str(path), content)
    print('Pacote:', args.output.resolve())

if __name__ == '__main__':
    main()
