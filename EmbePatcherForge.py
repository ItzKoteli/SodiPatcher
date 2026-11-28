import io
import os
import struct
import zipfile

TARGET_JAR = "12.jar"
OUT_JAR = "12-patched.jar"

# Целевые классы проверки драйвера в разных версиях Embeddium
EMBEDDIUM_CLASSES = (
    "GraphicsDriverChecks.class",
    "NvidiaDriverVersion.class",
    "NvidiaWorkarounds.class",
    "DriverScanner.class",
)

# Методы без возвращаемого значения (void) -> ставим RETURN
VOID_METHODS = {
    "postContextInit",
    "checkDrivers",
    "onContextInitialized",
}

# Методы проверки (boolean) -> возвращаем false (ICONST_0 + IRETURN)
BOOL_METHODS = {
    "isAffected",
    "isBroken",
    "hasUnsupportedDriver",
}


def patch_embeddium_class(class_bytes):
  data = bytearray(class_bytes)
  if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
    return class_bytes, []

  cp_count = struct.unpack(">H", data[8:10])[0]
  pos = 10
  cp = [None] * cp_count
  i = 1

  while i < cp_count:
    tag = data[pos]
    pos += 1
    if tag == 1:
      length = struct.unpack(">H", data[pos : pos + 2])[0]
      pos += 2
      cp[i] = data[pos : pos + length].decode("utf-8", errors="ignore")
      pos += length
    elif tag in (3, 4):
      pos += 4
    elif tag in (5, 6):
      pos += 8
      i += 1
    elif tag in (7, 8, 16, 19, 20):
      pos += 2
    elif tag in (9, 10, 11, 12, 17, 18):
      pos += 4
    elif tag == 15:
      pos += 3
    i += 1

  pos += 6
  interfaces_count = struct.unpack(">H", data[pos : pos + 2])[0]
  pos += 2 + interfaces_count * 2

  fields_count = struct.unpack(">H", data[pos : pos + 2])[0]
  pos += 2
  for _ in range(fields_count):
    pos += 6
    attr_count = struct.unpack(">H", data[pos : pos + 2])[0]
    pos += 2
    for _ in range(attr_count):
      attr_len = struct.unpack(">I", data[pos + 2 : pos + 6])[0]
      pos += 6 + attr_len

  methods_count = struct.unpack(">H", data[pos : pos + 2])[0]
  pos += 2
  patched_methods = []

  for _ in range(methods_count):
    access_flags, name_idx, desc_idx, attr_count = struct.unpack(
        ">HHHH", data[pos : pos + 8]
    )
    pos += 8
    m_name = cp[name_idx]
    m_desc = cp[desc_idx]

    is_static = (access_flags & 0x0008) != 0
    locals_count = 0 if is_static else 1
    args_str = m_desc[1 : m_desc.find(")")]
    idx = 0
    while idx < len(args_str):
      ch = args_str[idx]
      if ch in ("J", "D"):
        locals_count += 2
        idx += 1
      elif ch == "L":
        locals_count += 1
        idx = args_str.find(";", idx) + 1
      elif ch == "[":
        while args_str[idx] == "[":
          idx += 1
        if args_str[idx] == "L":
          idx = args_str.find(";", idx) + 1
        else:
          idx += 1
        locals_count += 1
      else:
        locals_count += 1
        idx += 1

    for _ in range(attr_count):
      attr_name_idx, attr_len = struct.unpack(">HI", data[pos : pos + 6])
      attr_name = cp[attr_name_idx]

      if attr_name == "Code":
        new_bytecode = None
        max_stack = 0

        if m_name in VOID_METHODS and m_desc.endswith(")V"):
          new_bytecode = b"\xb1"  # RETURN
          max_stack = 0
        elif m_name in BOOL_METHODS and m_desc.endswith(")Z"):
          new_bytecode = b"\x03\xac"  # ICONST_0 (false), IRETURN
          max_stack = 1

        if new_bytecode is not None:
          new_code_body = (
              struct.pack(
                  ">HHI", max_stack, max(locals_count, 2), len(new_bytecode)
              )
              + new_bytecode
              + struct.pack(">HH", 0, 0)
          )
          new_attr = (
              struct.pack(">HI", attr_name_idx, len(new_code_body))
              + new_code_body
          )

          old_end = pos + 6 + attr_len
          data = data[:pos] + new_attr + data[old_end:]
          attr_len = len(new_code_body)
          patched_methods.append(f"{m_name}{m_desc}")

      pos += 6 + attr_len

  return bytes(data), patched_methods


def process_zip_bytes(raw_bytes, prefix=""):
  in_buf = io.BytesIO(raw_bytes)
  out_buf = io.BytesIO()
  patched_list = []

  with zipfile.ZipFile(in_buf, "r") as zin, zipfile.ZipFile(
      out_buf, "w", zipfile.ZIP_DEFLATED
  ) as zout:
    for item in zin.infolist():
      fname = item.filename
      if fname.startswith("META-INF/") and fname.upper().endswith(
          (".SF", ".RSA", ".DSA", ".EC")
      ):
        continue

      content = zin.read(fname)

      if fname.endswith(EMBEDDIUM_CLASSES):
        content, methods = patch_embeddium_class(content)
        if methods:
          patched_list.append((f"{prefix}{fname}", methods))
      elif fname.endswith(".jar"):
        sub_content, sub_patched = process_zip_bytes(
            content, prefix=f"{prefix}{fname} -> "
        )
        if sub_patched:
          content = sub_content
          patched_list.extend(sub_patched)

      zout.writestr(item, content)

  return out_buf.getvalue(), patched_list


def patch():
  if not os.path.exists(TARGET_JAR):
    print(f"❌ Файл {TARGET_JAR} не найден в текущей папке.")
    return

  with open(TARGET_JAR, "rb") as f:
    raw_jar = f.read()

  patched_jar, total_patched = process_zip_bytes(raw_jar)

  if total_patched:
    with open(OUT_JAR, "wb") as f:
      f.write(patched_jar)
    print(f"✅ Готово: {OUT_JAR}")
    for cls_name, methods in total_patched:
      print(f"   └─ {cls_name} -> отключено: {', '.join(methods)}")
  else:
    print(f"⚠️ В {TARGET_JAR} не найдены целевые методы Embeddium для патча.")


if __name__ == "__main__":
  patch()
