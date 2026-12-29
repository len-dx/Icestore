#import <Python/Python.h>
#import <Foundation/Foundation.h>
#import "Runtime.h"

extern int64_t ice_app(const void *, size_t, void *, size_t);
extern int64_t ice_adi(const void *, size_t, void *, size_t);
extern int64_t ice_crypto(uint32_t, const void *, size_t, void *, size_t);

static PyObject *bridge(void) {
    static PyModuleDef def = {PyModuleDef_HEAD_INIT, "_icestore_app", NULL, -1, NULL};
    PyObject *mod = PyModule_Create(&def);
    if (!mod) return NULL;
    if (PyModule_Add(mod, "ice_app", PyLong_FromVoidPtr((void *)ice_app)) ||
        PyModule_Add(mod, "ice_crypto", PyLong_FromVoidPtr((void *)ice_crypto)) ||
        PyModule_Add(mod, "ice_adi", PyLong_FromVoidPtr((void *)ice_adi))) {
        Py_DECREF(mod);
        return NULL;
    }
    return mod;
}

int ice_start(void) {
    NSString *root = NSBundle.mainBundle.resourcePath;
    NSString *home = [root stringByAppendingPathComponent:@"python"];
    setenv("SSL_CERT_FILE", [root stringByAppendingPathComponent:@"app/cacert.pem"].fileSystemRepresentation, 1);
    if (PyImport_AppendInittab("_icestore_app", bridge)) return -1;
    PyPreConfig pre;
    PyPreConfig_InitIsolatedConfig(&pre);
    pre.utf8_mode = 1;
    if (PyStatus_Exception(Py_PreInitialize(&pre))) return -1;
    PyConfig config;
    PyConfig_InitIsolatedConfig(&config);
    config.buffered_stdio = config.write_bytecode = 0;
    config.install_signal_handlers = 1;
    PyStatus status = PyConfig_SetBytesString(&config, &config.home, home.fileSystemRepresentation);
    if (!PyStatus_Exception(status)) status = Py_InitializeFromConfig(&config);
    PyConfig_Clear(&config);
    if (PyStatus_Exception(status)) return -1;
    return PyRun_SimpleString("import sys, os\n"
                              "sys.path.insert(0, os.path.join(os.path.dirname(sys.prefix), 'app'))\n"
                              "from icestore.host.native import run\nrun()\n");
}
