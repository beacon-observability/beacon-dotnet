// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal static class SqlBoundary
{
    internal static string Insert(string sql, string system, bool prepared, bool append, string comment)
    {
        var start = 0;
        while (start < sql.Length && Space(sql[start]))
        {
            start++;
        }

        var end = sql.Length;
        while (end > start && Space(sql[end - 1]))
        {
            end--;
        }

        if (start == end || sql.All(c => c == ';' || Space(c)))
        {
            return sql;
        }

        var mysql = system is "mysql" or "mariadb";
        var postgres = system == "postgresql";
        var sqlServer = system == "microsoft.sql_server";
        var escape = sql[start] == '{';
        if (postgres && escape)
        {
            return sql;
        }

        var call = end - start > 4 && string.Compare(sql, start, "CALL", 0, 4, StringComparison.OrdinalIgnoreCase) == 0 &&
                   (Space(sql[start + 4]) || sql[start + 4] == '(');
        append |= call || (mysql && escape) || (postgres && sql.AsSpan().IndexOf("/*+".AsSpan()) >= 0) || (sqlServer && (escape || prepared));
        var position = sql[end - 1] == ';' ? end - 1 : sql.Length;
        var boundary = position;
        while (boundary > start && Space(sql[boundary - 1]))
        {
            boundary--;
        }

        // Only scan the body for append safety or a possible existing boundary comment.
        if (append || At(sql, start, '/', '*') || At(sql, boundary - 2, '*', '/'))
        {
            if (!Safe(sql, start, boundary, mysql, postgres, sqlServer, system == "oracle.db", append, ref position))
            {
                return sql;
            }
        }

        if (!append)
        {
            return sql.Insert(start, comment + " ");
        }

        return sql.Insert(position, Space(sql[position - 1]) ? comment : " " + comment);
    }

    private static bool Safe(string sql, int start, int boundary, bool mysql, bool postgres, bool sqlServer, bool oracle, bool append, ref int position)
    {
        for (var i = start; i < sql.Length; i++)
        {
            var c = sql[i];
            if ((mysql && c == '#') || (At(sql, i, '-', '-') && (!mysql || i + 2 == sql.Length || sql[i + 2] <= ' ')))
            {
                while (i < sql.Length && sql[i] != '\n' && (mysql || sql[i] != '\r'))
                {
                    i++;
                }

                if (i == sql.Length)
                {
                    return !append;
                }

                // A semicolon before the line terminator belongs to the comment.
                if (i > position)
                {
                    position = sql.Length;
                }
            }
            else if (At(sql, i, '/', '*'))
            {
                var open = i;
                i = BlockEnd(sql, i, postgres || sqlServer);
                if (i < 0)
                {
                    return !append;
                }

                if (open == start || i + 1 == boundary)
                {
                    foreach (var key in DbmComment.Keys)
                    {
                        if (sql.IndexOf(key + "='", open, i - open + 1, StringComparison.Ordinal) >= 0)
                        {
                            return false;
                        }
                    }
                }
            }
            else if (postgres && c == '$' && (i == 0 || !Identifier(sql[i - 1])))
            {
                var tagEnd = i + 1;
                while (tagEnd < sql.Length && sql[tagEnd] != '$' && Identifier(sql[tagEnd]))
                {
                    tagEnd++;
                }

                if (tagEnd < sql.Length && sql[tagEnd] == '$' && !char.IsDigit(sql[i + 1]))
                {
                    var tag = sql.Substring(i, tagEnd - i + 1);
                    var close = sql.IndexOf(tag, tagEnd + 1, StringComparison.Ordinal);
                    if (close < 0)
                    {
                        return !append;
                    }

                    i = close + tag.Length - 1;
                }
            }
            else if (oracle && c == '\'' && i > 0 && sql[i - 1] is 'q' or 'Q' && i + 1 < sql.Length)
            {
                var delimiter = sql[++i] switch
                {
                    '[' => ']',
                    '{' => '}',
                    '(' => ')',
                    '<' => '>',
                    var other => other
                };
                var close = sql.IndexOf(delimiter + "'", i + 1, StringComparison.Ordinal);
                if (close < 0)
                {
                    return !append;
                }

                i = close + 1;
            }
            else if (c is '\'' or '"' || (mysql && c == '`') || (sqlServer && c == '['))
            {
                var escapes = postgres && c == '\'' && i > 0 && sql[i - 1] is 'e' or 'E' && (i == 1 || !Identifier(sql[i - 2]));
                i = QuoteEnd(sql, i, c == '[' ? ']' : c, escapes, mysql && append && c != '`');
                if (i < 0)
                {
                    return !append;
                }
            }
        }

        return true;
    }

    private static int QuoteEnd(string sql, int i, char quote, bool escapes, bool ambiguous)
    {
        while (++i < sql.Length)
        {
            if (sql[i] == '\\' && ambiguous)
            {
                return -1;
            }

            if (sql[i] == '\\' && escapes)
            {
                i++;
            }
            else if (At(sql, i, quote, quote))
            {
                i++;
            }
            else if (sql[i] == quote)
            {
                return i;
            }
        }

        return -1;
    }

    private static int BlockEnd(string sql, int i, bool nested)
    {
        var depth = 1;
        for (i += 2; i < sql.Length; i++)
        {
            if (nested && At(sql, i, '/', '*'))
            {
                depth++;
                i++;
            }
            else if (At(sql, i, '*', '/'))
            {
                if (--depth == 0)
                {
                    return i + 1;
                }

                i++;
            }
        }

        return -1;
    }

    private static bool At(string sql, int i, char first, char second) =>
        i >= 0 && i + 1 < sql.Length && sql[i] == first && sql[i + 1] == second;

    private static bool Identifier(char c) => c is '_' or '$' or >= '\u0080' || char.IsLetterOrDigit(c);

    private static bool Space(char c) => c is ' ' or (>= '\t' and <= '\r');
}
