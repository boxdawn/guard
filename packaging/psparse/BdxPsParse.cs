// Reads a PowerShell command on stdin and prints what PowerShell's own parser
// sees, as JSON, for boxdawn_guard/powershell_guard.py to judge. It judges
// nothing itself and runs nothing.
//
// Built against the System.Management.Automation.dll of Windows PowerShell
// 5.1, which ships with Windows (packaging/psparse/build.ps1).
//
// A value is either null (known only at run time) or a list of parts: a
// string is literal text, {"var": name} is a variable the Python side may
// resolve from a straight-line assignment.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation.Language;
using System.Text;

static class BdxPsParse
{
    static int Main()
    {
        var src = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)).ReadToEnd();
        Token[] tokens;
        ParseError[] errors;
        var ast = Parser.ParseInput(src, out tokens, out errors);

        var o = new StringBuilder();
        o.Append("{\"errors\":").Append(errors.Length);
        o.Append(",\"commands\":[");
        bool first = true;
        foreach (CommandAst c in ast.FindAll(a => a is CommandAst, true))
        {
            if (!first) o.Append(',');
            first = false;
            Command(o, c);
        }
        // Redirections hang on any command, `'x' > f` included.
        o.Append("],\"writes\":[");
        first = true;
        foreach (CommandBaseAst c in ast.FindAll(a => a is CommandBaseAst, true))
        {
            foreach (var r in c.Redirections)
            {
                var f = r as FileRedirectionAst;
                if (f == null) continue;  // 2>&1 and the like write no file
                if (!first) o.Append(',');
                first = false;
                o.Append("{\"start\":").Append(c.Extent.StartOffset)
                 .Append(",\"append\":").Append(f.Append ? "true" : "false")
                 .Append(",\"to\":").Append(Val(f.Location)).Append('}');
            }
        }
        o.Append("],\"assignments\":[");
        first = true;
        foreach (var a in ast.FindAll(a => a is AssignmentStatementAst || a is ForEachStatementAst
                                           || a is ParameterAst || IsIncrement(a), true))
        {
            if (!first) o.Append(',');
            first = false;
            Assignment(o, a, ast);
        }
        o.Append("]}");

        var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false));
        stdout.Write(o.ToString());
        stdout.Flush();
        return 0;
    }

    static bool IsIncrement(Ast a)
    {
        var u = a as UnaryExpressionAst;
        return u != null && (u.TokenKind == TokenKind.PlusPlus || u.TokenKind == TokenKind.MinusMinus
                             || u.TokenKind == TokenKind.PostfixPlusPlus || u.TokenKind == TokenKind.PostfixMinusMinus);
    }

    static void Command(StringBuilder o, CommandAst c)
    {
        o.Append("{\"start\":").Append(c.Extent.StartOffset);
        o.Append(",\"name\":").Append(Str(c.GetCommandName()));
        o.Append(",\"op\":").Append(Str(c.InvocationOperator.ToString()));
        o.Append(",\"head\":").Append(Str(c.CommandElements[0].GetType().Name));
        var head = c.CommandElements[0] as ExpressionAst;
        if (head != null && c.GetCommandName() == null) o.Append(",\"head_v\":").Append(Val(head));
        o.Append(",\"elems\":[");
        bool first = true;
        foreach (var e in c.CommandElements.Skip(1))
        {
            if (!first) o.Append(',');
            first = false;
            var p = e as CommandParameterAst;
            if (p != null)
            {
                o.Append("{\"p\":").Append(Str(p.ParameterName)).Append(",\"raw\":").Append(Str(p.Extent.Text));
                if (p.Argument != null)
                {
                    string a = Val(p.Argument);
                    o.Append(",\"a\":").Append(a);
                    string fa = a == "null" ? Fold(p.Argument, 0) : null;
                    if (fa != null) o.Append(",\"fa\":[").Append(Str(fa)).Append(']');
                    // `-Path:.env,README.md`: the values of a list stuck to the name
                    var list = p.Argument as ArrayLiteralAst;
                    if (list != null)
                        o.Append(",\"as\":[").Append(string.Join(",", list.Elements.Select(Val))).Append(']');
                    string fas = FoldedList(p.Argument, 0);
                    if (fas != null) o.Append(",\"fas\":").Append(fas);
                }
                o.Append('}');
                continue;
            }
            var arr = e as ArrayLiteralAst;
            if (arr != null)
            {
                o.Append("{\"vs\":[").Append(string.Join(",", arr.Elements.Select(Val))).Append(']');
                string fvs = FoldedList(arr, 0);
                if (fvs != null) o.Append(",\"fvs\":").Append(fvs);
                o.Append('}');
                continue;
            }
            var v = e as VariableExpressionAst;
            if (v != null && v.Splatted)
            {
                o.Append("{\"splat\":true,\"svar\":").Append(Str(v.VariablePath.UserPath)).Append('}');
                continue;
            }
            string val = Val(e as ExpressionAst);
            o.Append("{\"v\":").Append(val);
            string fv = val == "null" ? Fold(e as ExpressionAst, 0) : null;
            if (fv != null) o.Append(",\"fv\":[").Append(Str(fv)).Append(']');
            string fl = val == "null" && fv == null ? FoldedList(e as ExpressionAst, 0) : null;
            if (fl != null) o.Append(",\"fvs\":").Append(fl);  // `@('.env')`: a list, not one value
            o.Append('}');
        }
        o.Append(']');

        var pipe = c.Parent as PipelineAst;
        int index = pipe == null ? 0 : pipe.PipelineElements.IndexOf(c);
        o.Append(",\"pipe_index\":").Append(index);
        if (index > 0)
        {
            var prev = pipe.PipelineElements[index - 1] as CommandExpressionAst;
            bool text = prev != null && (prev.Expression is StringConstantExpressionAst
                                         || prev.Expression is ExpandableStringExpressionAst);
            o.Append(",\"pipe_from_text\":").Append(text ? Val(prev.Expression) : "false");
        }
        o.Append('}');
    }

    static void Assignment(StringBuilder o, Ast a, ScriptBlockAst root)
    {
        string name = null, op = "Equals", value = "null", fvalue = null, fvals = null, fhash = null;
        bool top = false;
        var s = a as AssignmentStatementAst;
        if (s != null)
        {
            var left = s.Left as VariableExpressionAst;
            name = left == null ? null : left.VariablePath.UserPath;
            op = s.Operator.ToString();
            var named = s.Parent as NamedBlockAst;
            top = named != null && named.Parent == root;
            var right = s.Right as CommandExpressionAst;
            if (right != null) value = Val(right.Expression);
            // For the second reading: a value spelled from literal text (`$p = ('.e'+'nv')`),
            // or a list of values (`$p = 'a','.env'`, `$p = @('a','.env')`).
            if (right != null && value == "null" && right.Redirections.Count == 0)
            {
                var arr = right.Expression as ArrayLiteralAst;
                if (arr != null)
                {
                    var parts = new List<string>();
                    foreach (var x in arr.Elements)
                    {
                        string v = Val(x);
                        string fx = v == "null" ? Fold(x, 1) : null;
                        parts.Add(fx != null ? "[" + Str(fx) + "]" : v);
                    }
                    fvals = "[" + string.Join(",", parts) + "]";
                }
                else if (right.Expression is HashtableAst)
                {
                    fhash = Hash((HashtableAst)right.Expression);
                }
                else
                {
                    string one = Fold(right.Expression, 0);
                    if (one != null) fvalue = "[" + Str(one) + "]";
                    else fvals = FoldedList(right.Expression, 0);
                }
            }
        }
        var f = a as ForEachStatementAst;
        if (f != null) { name = f.Variable.VariablePath.UserPath; op = "ForEach"; }
        // `function f($p)`, `param($p)`: inside, `$p` is what the caller passed.
        var pa = a as ParameterAst;
        if (pa != null) { name = pa.Name.VariablePath.UserPath; op = "Parameter"; }
        var u = a as UnaryExpressionAst;
        if (u != null)
        {
            var v = u.Child as VariableExpressionAst;
            name = v == null ? null : v.VariablePath.UserPath;
            op = "Increment";
        }
        o.Append("{\"var\":").Append(Str(name)).Append(",\"op\":").Append(Str(op))
         .Append(",\"top\":").Append(top ? "true" : "false")
         .Append(",\"pos\":").Append(a.Extent.StartOffset)
         .Append(",\"value\":").Append(value);
        if (fvalue != null) o.Append(",\"fvalue\":").Append(fvalue);
        if (fvals != null) o.Append(",\"fvals\":").Append(fvals);
        if (fhash != null) o.Append(",\"fhash\":").Append(fhash);
        o.Append('}');
    }

    // `@{ Path = '.env'; Force = $true }`, to read what splatting it gives a command: each
    // entry as [name, value], the value true or false for `$true` / `$false`, the value as Val
    // reads it (or folded), {"many": [...]} for a list, null when it cannot be read. Null when
    // a name is not literal text.
    static string Hash(HashtableAst h)
    {
        var pairs = new List<string>();
        foreach (var kv in h.KeyValuePairs)
        {
            var key = kv.Item1 as StringConstantExpressionAst;
            if (key == null) return null;
            var pipe = kv.Item2 as PipelineAst;
            var ce = pipe != null && pipe.PipelineElements.Count == 1
                ? pipe.PipelineElements[0] as CommandExpressionAst : null;
            string pv = "null";
            if (ce != null && ce.Redirections.Count == 0)
            {
                var ve = ce.Expression as VariableExpressionAst;
                string vn = ve == null ? null : ve.VariablePath.UserPath.ToLowerInvariant();
                var list = ce.Expression as ArrayLiteralAst;
                if (vn == "true" || vn == "false") pv = vn;
                else if (list != null)
                {
                    var parts = new List<string>();
                    foreach (var x in list.Elements)
                    {
                        string v = Val(x);
                        string fx = v == "null" ? Fold(x, 1) : null;
                        parts.Add(fx != null ? "[" + Str(fx) + "]" : v);
                    }
                    pv = "{\"many\":[" + string.Join(",", parts) + "]}";
                }
                else
                {
                    pv = Val(ce.Expression);
                    string fx = pv == "null" ? Fold(ce.Expression, 1) : null;
                    if (fx != null) pv = "[" + Str(fx) + "]";
                }
            }
            pairs.Add("[" + Str(key.Value) + "," + pv + "]");
        }
        return "[" + string.Join(",", pairs) + "]";
    }

    static string Val(ExpressionAst e)
    {
        var s = e as StringConstantExpressionAst;
        if (s != null) return "[" + Str(s.Value) + "]";
        var v = e as VariableExpressionAst;
        if (v != null) return v.Splatted ? "null" : "[{\"var\":" + Str(v.VariablePath.UserPath) + "}]";
        var x = e as ExpandableStringExpressionAst;
        if (x != null) return Expandable(x);
        return "null";
    }

    // A value the line spells out from literal text only, for a second reading the
    // Python side gives the line ("fv", "fa" beside "v", "a"): `('-f')`, `('.e'+'nv')`,
    // `$('-f')`, `(echo '-f')`, `(Resolve-Path .env)`, `(Join-Path a b)`. Null for
    // anything else: a variable, a number, a call, a parameter, a redirect, a pipe.
    static string Fold(ExpressionAst e, int depth)
    {
        if (e == null || depth > 32) return null;
        var s = e as StringConstantExpressionAst;
        if (s != null) return s.Value;
        var x = e as ExpandableStringExpressionAst;
        if (x != null) return x.NestedExpressions.Count == 0 ? x.Value : null;
        var paren = e as ParenExpressionAst;
        if (paren != null) return FoldPipeline(paren.Pipeline as PipelineAst, depth);
        var sub = e as SubExpressionAst;
        if (sub != null)
        {
            var body = sub.SubExpression;
            if (body.Statements.Count != 1 || body.Traps != null) return null;
            return FoldPipeline(body.Statements[0] as PipelineAst, depth);
        }
        var b = e as BinaryExpressionAst;
        if (b != null && b.Operator == TokenKind.Plus)
        {
            // `a + b + c` nests to the left: walk the pieces without spending depth on each.
            var pieces = new List<ExpressionAst>();
            ExpressionAst left = b;
            for (var bb = b; bb != null && bb.Operator == TokenKind.Plus; bb = left as BinaryExpressionAst)
            {
                if (pieces.Count == 256) return null;
                pieces.Add(bb.Right);
                left = bb.Left;
            }
            pieces.Add(left);
            pieces.Reverse();
            // `+` joins text only when its left side is text. `(Resolve-Path x)` gives a PathInfo:
            // first, `+` fails; later, it joins the full path, not `x`.
            if (pieces.Any(GivesPathInfo)) return null;
            var text = new StringBuilder();
            foreach (var piece in pieces)
            {
                string f = Fold(piece, depth + 1);
                if (f == null) return null;
                text.Append(f);
            }
            return text.ToString();
        }
        return null;
    }

    // A list the line spells out from literal text, for the second reading ("fvs", "fas"
    // beside "vs", "as"): `README.md,('.e'+'nv')`, `@('.env')`, `('a','.env')`. Each value
    // as Val reads it, folded where Val cannot read it. Null when nothing in it is folded.
    static string FoldedList(ExpressionAst e, int depth)
    {
        if (e == null || depth > 32) return null;
        var arr = e as ArrayLiteralAst;
        if (arr != null)
        {
            bool folded = false;
            var parts = new List<string>();
            foreach (var x in arr.Elements)
            {
                string v = Val(x);
                string f = v == "null" ? Fold(x, depth + 1) : null;
                if (f != null) { v = "[" + Str(f) + "]"; folded = true; }
                parts.Add(v);
            }
            return folded ? "[" + string.Join(",", parts) + "]" : null;
        }
        PipelineAst pipe = null;
        var ae = e as ArrayExpressionAst;
        if (ae != null)
        {
            var body = ae.SubExpression;
            if (body.Statements.Count != 1 || body.Traps != null) return null;
            pipe = body.Statements[0] as PipelineAst;
        }
        var paren = e as ParenExpressionAst;
        if (paren != null) pipe = paren.Pipeline as PipelineAst;
        if (pipe == null || pipe.PipelineElements.Count != 1) return null;
        var ce = pipe.PipelineElements[0] as CommandExpressionAst;
        if (ce == null || ce.Redirections.Count != 0) return null;
        var inner = ce.Expression as ArrayLiteralAst;
        if (inner != null)
        {
            // the whole list was one unread value: each value is new, read or folded
            var parts = new List<string>();
            foreach (var x in inner.Elements)
            {
                string v = Val(x);
                string f = v == "null" ? Fold(x, depth + 2) : null;
                parts.Add(f != null ? "[" + Str(f) + "]" : v);
            }
            return "[" + string.Join(",", parts) + "]";
        }
        if (ae == null) return null;  // `('x')`: one value, which Fold reads
        string one = Fold(ce.Expression, depth + 1);
        return one == null ? null : "[[" + Str(one) + "]]";
    }

    static bool GivesPathInfo(ExpressionAst e)
    {
        var paren = e as ParenExpressionAst;
        var sub = e as SubExpressionAst;
        PipelineAst pipe = paren != null ? paren.Pipeline as PipelineAst
            : sub != null && sub.SubExpression.Statements.Count == 1 ? sub.SubExpression.Statements[0] as PipelineAst : null;
        var c = pipe == null || pipe.PipelineElements.Count != 1 ? null : pipe.PipelineElements[0] as CommandAst;
        string name = c == null ? null : c.GetCommandName();
        return name != null && (name.ToLowerInvariant() == "resolve-path" || name.ToLowerInvariant() == "rvpa");
    }

    static string FoldPipeline(PipelineAst pipe, int depth)
    {
        if (pipe == null || pipe.PipelineElements.Count != 1) return null;
        var ce = pipe.PipelineElements[0] as CommandExpressionAst;
        if (ce != null) return ce.Redirections.Count == 0 ? Fold(ce.Expression, depth + 1) : null;
        var c = pipe.PipelineElements[0] as CommandAst;
        if (c == null || c.Redirections.Count != 0 || c.InvocationOperator != TokenKind.Unknown) return null;
        string name = c.GetCommandName();
        if (name == null) return null;
        name = name.ToLowerInvariant();
        var args = c.CommandElements.Skip(1).ToList();
        if (args.Any(a => !(a is ExpressionAst))) return null;  // a parameter: not plain text
        if (args.Count == 1 && (name == "echo" || name == "write" || name == "write-output"
                                || name == "resolve-path" || name == "rvpa" || name == "convert-path" || name == "cvpa"))
            return Fold(args[0] as ExpressionAst, depth + 1);
        if (args.Count == 2 && name == "join-path")
        {
            string parent = Fold(args[0] as ExpressionAst, depth + 1);
            if (parent == "") return null;  // PowerShell refuses an empty parent
            string child = parent == null ? null : Fold(args[1] as ExpressionAst, depth + 1);
            return child == null ? null : parent.TrimEnd('\\', '/') + "\\" + child.TrimStart('\\', '/');
        }
        return null;
    }

    // "$dir\file" -> ["", {"var":"dir"}, "\file"]. Only the plain forms: a
    // backtick escape, a doubled quote, a here-string or `$(...)` is null.
    static string Expandable(ExpandableStringExpressionAst x)
    {
        if (x.NestedExpressions.Count == 0) return "[" + Str(x.Value) + "]";
        string text = x.Extent.Text;
        int skip;
        if (x.StringConstantType == StringConstantType.DoubleQuoted) skip = 1;
        else if (x.StringConstantType == StringConstantType.BareWord) skip = 0;
        else return "null";
        string inner = text.Substring(skip, text.Length - 2 * skip);
        if (inner.IndexOf('`') >= 0 || inner.IndexOf("\"\"") >= 0) return "null";
        int baseOffset = x.Extent.StartOffset + skip, at = 0;
        var parts = new List<string>();
        foreach (var n in x.NestedExpressions.OrderBy(n => n.Extent.StartOffset))
        {
            var v = n as VariableExpressionAst;
            if (v == null) return "null";
            int start = n.Extent.StartOffset - baseOffset;
            parts.Add(Str(inner.Substring(at, start - at)));
            parts.Add("{\"var\":" + Str(v.VariablePath.UserPath) + "}");
            at = n.Extent.EndOffset - baseOffset;
        }
        parts.Add(Str(inner.Substring(at)));
        return "[" + string.Join(",", parts) + "]";
    }

    static string Str(string s)
    {
        if (s == null) return "null";
        var b = new StringBuilder("\"");
        foreach (char ch in s)
        {
            switch (ch)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    if (ch < 0x20) b.Append("\\u").Append(((int)ch).ToString("x4"));
                    else b.Append(ch);
                    break;
            }
        }
        return b.Append('"').ToString();
    }
}
