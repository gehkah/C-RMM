// Drop-in replacement for System.Web.Script.Serialization.JavaScriptSerializer.
// The dashboard generator loads it from the server assembly, so both components share one JSON dialect.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;

namespace System.Web.Script.Serialization {
    public sealed class JavaScriptSerializer {
        public int MaxJsonLength { get; set; } = 2097152;
        public int RecursionLimit { get; set; } = 100;

        public T Deserialize<T>(string input) {
            object v = Deserialize(input, typeof(T));
            return v == null ? default(T) : (T)v;
        }

        public object Deserialize(string input, Type targetType) {
            object v;
            return TryParse(input, false, out v) ? ConvertTo(v, targetType) : null;
        }

        // Nested arrays: object[] here, ArrayList in Deserialize<T>. The request handlers rely on both.
        public object DeserializeObject(string input) {
            object v;
            return TryParse(input, true, out v) ? v : null;
        }

        private bool TryParse(string input, bool asArray, out object value) {
            value = null;
            if (input == null) throw new ArgumentNullException("input");
            if (input.Length > MaxJsonLength) throw new ArgumentException("JSON exceeds MaxJsonLength.");
            if (string.IsNullOrWhiteSpace(input)) return false;
            try {
                using (var doc = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = RecursionLimit })) {
                    value = Read(doc.RootElement, asArray);
                    return true;
                }
            } catch (JsonException ex) { throw new ArgumentException("Invalid JSON: " + ex.Message, ex); }
        }

        private static string ReadString(JsonElement e) {
            try { return e.GetString(); }
            catch (InvalidOperationException) { return UnescapeLenient(e.GetRawText()); } // lone surrogates (truncated emoji)
        }

        private static string UnescapeLenient(string raw) {
            var sb = new StringBuilder(raw.Length);
            for (int i = 1; i < raw.Length - 1; i++) {
                char c = raw[i];
                if (c != '\\') { sb.Append(c); continue; }
                c = raw[++i];
                switch (c) {
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        sb.Append((char)int.Parse(raw.Substring(i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 4;
                        break;
                    default: sb.Append(c); break;
                }
            }
            return Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(sb.ToString())); // unpaired surrogates become U+FFFD
        }

        private static object Read(JsonElement e, bool asArray) {
            switch (e.ValueKind) {
                case JsonValueKind.Object:
                    var d = new Dictionary<string, object>();
                    foreach (var p in e.EnumerateObject()) d[p.Name] = Read(p.Value, asArray);
                    return d;
                case JsonValueKind.Array:
                    var l = new ArrayList();
                    foreach (var x in e.EnumerateArray()) l.Add(Read(x, asArray));
                    return asArray ? (object)l.ToArray() : l;
                case JsonValueKind.String: return ReadString(e);
                case JsonValueKind.True: return true;
                case JsonValueKind.False: return false;
                case JsonValueKind.Number:
                    int i; long n; decimal m;
                    if (e.TryGetInt32(out i)) return i;
                    if (e.TryGetInt64(out n)) return n;
                    if (e.TryGetDecimal(out m)) return m;
                    return e.GetDouble();
                default: return null;
            }
        }

        private static object ConvertTo(object v, Type t) {
            Type nt = Nullable.GetUnderlyingType(t);
            if (v == null) {
                if (t.IsValueType && nt == null) throw new InvalidOperationException("Cannot convert null to a value type.");
                return null;
            }
            if (nt != null) t = nt;
            if (t == typeof(object) || t.IsInstanceOfType(v)) return v;

            var dict = v as Dictionary<string, object>;
            if (dict != null) {
                Type dt = t.GetInterfaces().Concat(new[] { t }).FirstOrDefault(x => x.IsGenericType && x.GetGenericTypeDefinition() == typeof(IDictionary<,>));
                if (dt != null) {
                    Type vt = dt.GetGenericArguments()[1];
                    var res = (IDictionary)Activator.CreateInstance(t.IsInterface ? typeof(Dictionary<,>).MakeGenericType(typeof(string), vt) : t);
                    foreach (var kv in dict) res[kv.Key] = ConvertTo(kv.Value, vt);
                    return res;
                }
                object o = Activator.CreateInstance(t);
                const BindingFlags f = BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase;
                foreach (var kv in dict) {
                    var pi = t.GetProperty(kv.Key, f);
                    if (pi != null && pi.CanWrite) { pi.SetValue(o, ConvertTo(kv.Value, pi.PropertyType)); continue; }
                    var fi = t.GetField(kv.Key, f);
                    if (fi != null) fi.SetValue(o, ConvertTo(kv.Value, fi.FieldType));
                }
                return o;
            }

            var list = v as IList;
            if (list != null) {
                if (t.IsArray) {
                    var arr = Array.CreateInstance(t.GetElementType(), list.Count);
                    for (int i = 0; i < list.Count; i++) arr.SetValue(ConvertTo(list[i], t.GetElementType()), i);
                    return arr;
                }
                if (t.IsGenericType) {
                    Type et = t.GetGenericArguments()[0];
                    var res = (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(et));
                    foreach (var x in list) res.Add(ConvertTo(x, et));
                    return res;
                }
                throw new InvalidOperationException("Cannot convert array to " + t.Name);
            }

            if (t == typeof(string)) return Convert.ToString(v, CultureInfo.InvariantCulture);
            try {
                if (t.IsEnum) return v is string ? Enum.Parse(t, (string)v, true) : Enum.ToObject(t, v);
                return Convert.ChangeType(v, t, CultureInfo.InvariantCulture);
            } catch (Exception ex) when (ex is FormatException || ex is InvalidCastException || ex is OverflowException || ex is ArgumentException) {
                throw new InvalidOperationException("Cannot convert value to " + t.Name, ex);
            }
        }

        public string Serialize(object obj) {
            var sb = new StringBuilder();
            Write(sb, obj, 0);
            return sb.ToString();
        }

        private void Write(StringBuilder sb, object o, int depth) {
            if (depth > RecursionLimit) throw new ArgumentException("RecursionLimit exceeded.");
            // PowerShell hands over wrapped values; unwrap without referencing System.Management.Automation.
            if (o != null && o.GetType().FullName == "System.Management.Automation.PSObject")
                o = o.GetType().GetProperty("BaseObject").GetValue(o);
            if (o == null || o is DBNull) { sb.Append("null"); return; }
            if (o is string || o is char || o is Guid || o is Uri) { Quote(sb, o.ToString()); return; }
            if (o is bool) { sb.Append((bool)o ? "true" : "false"); return; }
            if (o is double) { double d = (double)o; sb.Append(double.IsFinite(d) ? d.ToString("R", CultureInfo.InvariantCulture) : "null"); return; }
            if (o is float) { float x = (float)o; sb.Append(float.IsFinite(x) ? x.ToString("R", CultureInfo.InvariantCulture) : "null"); return; }
            if (o is Enum) { sb.Append(((Enum)o).ToString("D")); return; }
            if (o is DateTime) {
                long ms = (long)(((DateTime)o).ToUniversalTime() - DateTime.UnixEpoch).TotalMilliseconds;
                sb.Append("\"\\/Date(").Append(ms.ToString(CultureInfo.InvariantCulture)).Append(")\\/\"");
                return;
            }
            if (o.GetType().IsPrimitive || o is decimal) { sb.Append(((IFormattable)o).ToString(null, CultureInfo.InvariantCulture)); return; }

            bool first = true;
            var dict = o as IDictionary;
            if (dict != null) {
                sb.Append('{');
                foreach (DictionaryEntry kv in dict) {
                    if (!first) sb.Append(',');
                    first = false;
                    Quote(sb, Convert.ToString(kv.Key, CultureInfo.InvariantCulture));
                    sb.Append(':');
                    Write(sb, kv.Value, depth + 1);
                }
                sb.Append('}');
                return;
            }
            var seq = o as IEnumerable;
            if (seq != null) {
                sb.Append('[');
                foreach (object x in seq) {
                    if (!first) sb.Append(',');
                    first = false;
                    Write(sb, x, depth + 1);
                }
                sb.Append(']');
                return;
            }

            sb.Append('{');
            Type t = o.GetType();
            foreach (var fi in t.GetFields(BindingFlags.Public | BindingFlags.Instance)) {
                if (!first) sb.Append(',');
                first = false;
                Quote(sb, fi.Name); sb.Append(':'); Write(sb, fi.GetValue(o), depth + 1);
            }
            foreach (var pi in t.GetProperties(BindingFlags.Public | BindingFlags.Instance)) {
                if (pi.GetMethod == null || pi.GetIndexParameters().Length > 0) continue;
                if (!first) sb.Append(',');
                first = false;
                Quote(sb, pi.Name); sb.Append(':'); Write(sb, pi.GetValue(o), depth + 1);
            }
            sb.Append('}');
        }

        private static void Quote(StringBuilder sb, string s) {
            sb.Append('"');
            foreach (char c in s) {
                switch (c) {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    // Same escapes as the original: the output stays safe inside <script> blocks.
                    case '<': case '>': case '&': case '\'': case '\u0085': case '\u2028': case '\u2029':
                        sb.Append("\\u").Append(((int)c).ToString("x4")); break;
                    default:
                        if (c < ' ') sb.Append("\\u").Append(((int)c).ToString("x4")); else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
