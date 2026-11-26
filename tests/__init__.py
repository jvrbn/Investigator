"""Shared filesystem assertions for synthetic, repository-local test fixtures."""

import ctypes
from ctypes import wintypes
import os
import shutil
import stat


def remove_test_tree(root):
    def make_writable(function, path, error):
        if os.name != "nt" or not isinstance(error[1], PermissionError):
            raise error[1]
        os.chmod(path, 0o700)
        function(path)

    shutil.rmtree(root, onerror=make_writable)


def try_symlink(path, target, *, directory=False):
    try:
        path.symlink_to(target, target_is_directory=directory)
    except OSError as error:
        if os.name == "nt" and error.winerror == 1314:
            return False
        raise
    return True


def symlink_or_skip(test, path, target, *, directory=False):
    if not try_symlink(path, target, directory=directory):
        test.skipTest("Windows symlink creation requires Developer Mode or symlink privilege")


def assert_private_mode(test, path, mode):
    if os.name != "nt":
        test.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        return
    if not path.is_dir():
        test.assertEqual(bool(path.stat().st_mode & stat.S_IWRITE), bool(mode & 0o200))
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    security.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, wintypes.LPVOID,
        wintypes.LPVOID, wintypes.LPVOID, wintypes.LPVOID,
        ctypes.POINTER(wintypes.LPVOID),
    ]
    security.GetNamedSecurityInfoW.restype = wintypes.DWORD
    security.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR), wintypes.LPVOID,
    ]
    security.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [wintypes.LPVOID]
    kernel.LocalFree.restype = wintypes.LPVOID
    descriptor, text = wintypes.LPVOID(), wintypes.LPWSTR()
    error = security.GetNamedSecurityInfoW(
        str(path), 1, 4, None, None, None, None, ctypes.byref(descriptor))
    if error:
        raise ctypes.WinError(error)
    try:
        if not security.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, 4, ctypes.byref(text), None):
            raise ctypes.WinError(ctypes.get_last_error())
        test.assertTrue(text.value.startswith("D:P"), text.value)
        test.assertEqual(text.value.count("("), 1, text.value)
        test.assertIn("(A;OICI;FA;;;OW)", text.value)
    finally:
        kernel.LocalFree(text)
        kernel.LocalFree(descriptor)
