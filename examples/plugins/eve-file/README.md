# Standalone EVE file plugin

Build Suricata first, then build this plugin against the installed SDK. On
Windows, run the build commands in an MSYS2 UCRT64 shell. The build toolchain
must provide the static archives for the enabled dependencies. On Linux, these
archives must contain position-independent code.

From the Suricata source directory, with `PREFIX` set to the absolute
installation path:

```sh
./autogen.sh
./configure --prefix="$PREFIX" --enable-shared-engine --disable-gccmarch-native
make -j4
make install
```

On Linux, Suricata installs `libsuricata.so` in the library directory. On
Windows, it installs `libsuricata.dll` next to `suricata.exe` and the MinGW
import library in the library directory. The CLI and plugin use the same
engine library. The Windows build uses static libpcap for offline capture and
the Windows system DLLs, including the UCRT. The installed binaries can run
from native Windows without MSYS2 on `PATH`.

Now build the plugin with `pkg-config` pointed at the installed SDK:

```sh
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
pkg-config --modversion suricata
make -C examples/plugins/eve-file
```

For native Windows `pkg-config`, use Windows paths such as `C:/suricata` and
separate multiple `PKG_CONFIG_PATH` entries with `;`. If Suricata was built
with `--libdir`, use that directory in `PKG_CONFIG_PATH`.

Set the plugin path in `suricata.yaml`. In the `outputs` section, configure
`eve-log` to use the plugin:

```yaml
plugins:
  - C:/suricata/plugins/eve-file.dll

outputs:
  - eve-log:
      enabled: yes
      filetype: eve-file-plugin
      filename: eve-plugin.json
      threaded: false
      types:
        - flow
```

On Linux, use the path to `eve-file.so`. Relative output filenames resolve
under Suricata's log directory. The plugin appends one JSON record per line
and defaults to `eve-plugin.json`. Its only export is `SCPluginRegister`.
Build and run it against the same Suricata installation when calling engine
functions through the installed C headers.
