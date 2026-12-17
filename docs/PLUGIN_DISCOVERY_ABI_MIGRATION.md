# Plugin discovery ABI repair

`qihse_plugin_get_info()` and `qihse_plugin_list_directory()` are now defined by
`libqihse.so`, matching their existing declarations in `core/qihse_plugin.h`.
Both return `QIHSE_ERROR_NOT_IMPLEMENTED` for valid arguments because plugin
loading and discovery are not implemented; null required arguments return
`QIHSE_ERROR_INVALID_ARGUMENT`. This adds missing symbols but does not enable
plugin execution or change the ABI version.

Existing clients need no source change. Rebuild the engine library and any SDK
export as a matched header/library pair before linking a client that calls either
symbol; rebuild those clients against the regenerated export. No stored-data
migration or reindex is required.

The separate vector subscription registry now rejects zero or overflowing
dimensions and defers callback-triggered unregister/destroy reclamation until
all nested dispatches finish. It remains a single-threaded registry; callers
must synchronize access from different threads.
