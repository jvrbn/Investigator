"""Handle-relative Windows case I/O, using only the Python standard library."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import errno
from functools import lru_cache
import os
from pathlib import Path
from typing import Iterator


FILE_ATTRIBUTE_READONLY = 0x1
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_READ_ATTRIBUTES = 0x80
FILE_WRITE_ATTRIBUTES = 0x100
DELETE = 0x10000
SYNCHRONIZE = 0x100000
FILE_OPEN_REPARSE_POINT = 0x200000
FILE_SYNCHRONOUS_IO_NONALERT = 0x20
FILE_DIRECTORY_FILE = 0x1
FILE_NON_DIRECTORY_FILE = 0x40
FILE_OPEN = 1
FILE_CREATE = 2
FILE_OPEN_IF = 3
FILE_SHARE_READ = 1
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
}


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(_UnicodeString)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", wintypes.LPVOID),
        ("SecurityQualityOfService", wintypes.LPVOID),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", wintypes.LPVOID), ("Information", ctypes.c_size_t)]


class _AttributeTagInfo(ctypes.Structure):
    _fields_ = [("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD)]


class _BasicInfo(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("FileAttributes", wintypes.DWORD),
    ]


class _FullDirectoryInfo(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wintypes.DWORD),
        ("FileIndex", wintypes.DWORD),
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("EndOfFile", ctypes.c_longlong),
        ("AllocationSize", ctypes.c_longlong),
        ("FileAttributes", wintypes.DWORD),
        ("FileNameLength", wintypes.DWORD),
        ("EaSize", wintypes.DWORD),
        ("FileName", wintypes.WCHAR * 1),
    ]


def _leaf(name: str) -> str:
    if (not name or name in {".", ".."} or name.endswith((" ", "."))
            or any(ord(char) < 32 or char in '\\/:<>"|?*' for char in name)
            or name.split(".", 1)[0].upper() in RESERVED_NAMES):
        raise OSError(errno.EINVAL, "Unsafe Windows path component")
    return name


class _WindowsAPI:
    def __init__(self) -> None:
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.nt = ctypes.WinDLL("ntdll", use_last_error=True)
        self.security = ctypes.WinDLL("advapi32", use_last_error=True)
        self.nt.NtCreateFile.argtypes = [
            ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
            ctypes.POINTER(_ObjectAttributes), ctypes.POINTER(_IoStatusBlock),
            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
        ]
        self.nt.NtCreateFile.restype = wintypes.LONG
        self.nt.RtlNtStatusToDosError.argtypes = [wintypes.LONG]
        self.nt.RtlNtStatusToDosError.restype = wintypes.ULONG
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel.CloseHandle.restype = wintypes.BOOL
        self.kernel.GetFileType.argtypes = [wintypes.HANDLE]
        self.kernel.GetFileType.restype = wintypes.DWORD
        self.kernel.GetVolumeInformationByHandleW.argtypes = [
            wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
        ]
        self.kernel.GetVolumeInformationByHandleW.restype = wintypes.BOOL
        self.kernel.GetFileInformationByHandleEx.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ]
        self.kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
        self.kernel.SetFileInformationByHandle.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ]
        self.kernel.SetFileInformationByHandle.restype = wintypes.BOOL
        self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.ULONG),
        ]
        self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        self.kernel.LocalFree.argtypes = [wintypes.HLOCAL]
        self.kernel.LocalFree.restype = wintypes.HLOCAL

    @contextmanager
    def private_security(self, create: bool) -> Iterator[ctypes.c_void_p | None]:
        if not create:
            yield None
            return
        descriptor = wintypes.LPVOID()
        # A protected DACL grants only the object's owner access, including on children.
        if not self.security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                "D:P(A;OICI;FA;;;OW)", 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield descriptor
        finally:
            self.kernel.LocalFree(descriptor)

    def close(self, handle: int) -> None:
        if not self.kernel.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())

    def attributes(self, handle: int) -> int:
        info = _AttributeTagInfo()
        if not self.kernel.GetFileInformationByHandleEx(
                handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        return info.FileAttributes

    def open(self, name: str, parent: int | None, *, directory: bool = False,
             create: bool = False, exclusive: bool = False, mode: int = 0o600,
             access: int | None = None) -> int:
        buffer = ctypes.create_unicode_buffer(name)
        length = len(name.encode("utf-16-le"))
        if length > 65532:
            raise OSError(errno.ENAMETOOLONG, "Windows path is too long")
        text = _UnicodeString(length, length + 2, ctypes.cast(buffer, wintypes.LPWSTR))
        desired = (0x1 | 0x20) if directory else (0x40000000 if create else 0x80000000)
        if access is not None:
            desired = access
        options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT
        options |= FILE_DIRECTORY_FILE if directory else FILE_NON_DIRECTORY_FILE
        attributes = FILE_ATTRIBUTE_DIRECTORY if directory else (
            FILE_ATTRIBUTE_NORMAL if mode & 0o200 else FILE_ATTRIBUTE_READONLY)
        disposition = (FILE_CREATE if exclusive else FILE_OPEN_IF) if create else FILE_OPEN
        handle = wintypes.HANDLE()
        status_block = _IoStatusBlock()
        with self.private_security(create) as descriptor:
            objects = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes), parent, ctypes.pointer(text), 0x40,
                descriptor, None,
            )
            status = self.nt.NtCreateFile(
                ctypes.byref(handle), desired | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                ctypes.byref(objects), ctypes.byref(status_block), None, attributes,
                FILE_SHARE_READ, disposition, options, None, 0,
            )
        if status < 0:
            raise ctypes.WinError(self.nt.RtlNtStatusToDosError(status))
        try:
            if parent is None:
                volume_flags = wintypes.DWORD()
                if not self.kernel.GetVolumeInformationByHandleW(
                        handle.value, None, 0, None, None, ctypes.byref(volume_flags), None, 0):
                    raise ctypes.WinError(ctypes.get_last_error())
                if not volume_flags.value & 0x8:  # FILE_PERSISTENT_ACLS
                    raise OSError(errno.ENOTSUP, "The case filesystem must support persistent ACLs")
            flags = self.attributes(handle.value)
            if flags & FILE_ATTRIBUTE_REPARSE_POINT:
                raise OSError(errno.ELOOP, "Reparse points are not permitted")
            if bool(flags & FILE_ATTRIBUTE_DIRECTORY) != directory:
                raise OSError(errno.EINVAL, "Unexpected file type")
            if self.kernel.GetFileType(handle.value) != 1:
                raise OSError(errno.EINVAL, "Only disk files and directories are permitted")
        except OSError:
            self.close(handle.value)
            raise
        return handle.value


@lru_cache(maxsize=1)
def _api() -> _WindowsAPI:
    if os.name != "nt":
        raise OSError(errno.ENOTSUP, "Native Windows file handles are unavailable")
    return _WindowsAPI()


class WindowsDirectory:
    def __init__(self, handle: int) -> None:
        self.handle = handle

    def __enter__(self) -> WindowsDirectory:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        _api().close(self.handle)

    @classmethod
    def root(cls, path: Path) -> WindowsDirectory:
        name = str(path.resolve(strict=True))
        if name.startswith("\\\\?\\"):
            name = "\\??\\" + name[4:]
        elif name.startswith("\\\\"):
            name = "\\??\\UNC\\" + name[2:]
        else:
            name = "\\??\\" + name
        return cls(_api().open(name, None, directory=True))

    def child(self, name: str, *, create: bool = False,
              exclusive: bool = False) -> WindowsDirectory:
        return WindowsDirectory(_api().open(
            _leaf(name), self.handle, directory=True, create=create, exclusive=exclusive))

    def open_file(self, name: str, *, create: bool = False, mode: int = 0o600) -> int:
        import msvcrt

        handle = _api().open(_leaf(name), self.handle, create=create, exclusive=create, mode=mode)
        try:
            return msvcrt.open_osfhandle(
                handle, os.O_BINARY | (os.O_WRONLY if create else os.O_RDONLY))
        except OSError:
            _api().close(handle)
            raise

    def names(self) -> list[str]:
        result = []
        buffer = ctypes.create_string_buffer(65536)
        information_class = 15  # FileFullDirectoryRestartInfo, then FileFullDirectoryInfo.
        while True:
            if not _api().kernel.GetFileInformationByHandleEx(
                    self.handle, information_class, buffer, ctypes.sizeof(buffer)):
                error = ctypes.get_last_error()
                if error == 18:  # ERROR_NO_MORE_FILES
                    return result
                raise ctypes.WinError(error)
            information_class = 14
            offset = 0
            while True:
                entry = _FullDirectoryInfo.from_buffer(buffer, offset)
                name = ctypes.wstring_at(
                    ctypes.addressof(buffer) + offset + _FullDirectoryInfo.FileName.offset,
                    entry.FileNameLength // ctypes.sizeof(wintypes.WCHAR),
                )
                if name not in {".", ".."}:
                    result.append(name)
                if not entry.NextEntryOffset:
                    break
                offset += entry.NextEntryOffset

    def unlink(self, name: str) -> None:
        api = _api()
        handle = api.open(_leaf(name), self.handle, access=DELETE | FILE_WRITE_ATTRIBUTES)
        try:
            attributes = api.attributes(handle)
            if attributes & FILE_ATTRIBUTE_READONLY:
                basic = _BasicInfo(FileAttributes=attributes & ~FILE_ATTRIBUTE_READONLY)
                if not api.kernel.SetFileInformationByHandle(
                        handle, 0, ctypes.byref(basic), ctypes.sizeof(basic)):
                    raise ctypes.WinError(ctypes.get_last_error())
            disposition = wintypes.BOOL(True)
            if not api.kernel.SetFileInformationByHandle(
                    handle, 4, ctypes.byref(disposition), ctypes.sizeof(disposition)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            api.close(handle)
