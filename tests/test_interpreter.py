"""Correctness, policy, and accounting checks for the AST interpreter."""

import ast
from dataclasses import FrozenInstanceError
import json
import unittest

from sandbox.errors import (
    ResourceLimitError,
    SecurityViolationError,
    UndefinedVariableError,
    UnsupportedOperationError,
)
from sandbox.interpreter import Interpreter, Limits, run


class OriginalInterfaceTest(unittest.TestCase):
    """Keep the original package's Interpreter and Environment usable."""

    def test_original_assignment_demo(self):
        interpreter = Interpreter()
        tree = ast.parse(
            "x = 10\ny = 20\naddition = x + y\nsubtraction = y - x\n"
            "multiplication = x * y\ndivision = y / x"
        )
        self.assertIsNone(interpreter.eval_node(tree))
        self.assertEqual(
            interpreter.environment.variables,
            {
                "x": 10,
                "y": 20,
                "addition": 30,
                "subtraction": 10,
                "multiplication": 200,
                "division": 2.0,
            },
        )

    def test_original_instance_preserves_its_environment(self):
        interpreter = Interpreter()
        interpreter.eval_node(ast.parse("x = 10"))
        interpreter.eval_node(ast.parse("y = x + 5"))
        self.assertEqual(interpreter.environment.get("y"), 15)
        self.assertEqual(
            interpreter.eval_node(ast.Name(id="x", ctx=ast.Load())), 10
        )
        self.assertEqual(interpreter.eval_node(ast.Constant(value=7)), 7)

    def test_missing_variable_keeps_original_error(self):
        interpreter = Interpreter()
        with self.assertRaises(UndefinedVariableError):
            interpreter.eval_node(ast.Name(id="missing", ctx=ast.Load()))
        self.assertEqual(interpreter.events[-1]["decision"], "failed")
        self.assertEqual(run("missing")["status"], "program_error")

    def test_ast_entry_point_does_not_bypass_policy(self):
        interpreter = Interpreter()
        with self.assertRaises(SecurityViolationError):
            interpreter.eval_node(ast.parse("x = 1\nimport os"))
        self.assertEqual(interpreter.environment.variables, {})
        self.assertEqual(interpreter.events[-1]["decision"], "rejected")
        with self.assertRaises(UnsupportedOperationError):
            interpreter.eval_node(ast.parse("class Example:\n    pass"))

    def test_ast_entry_point_enforces_resource_limits(self):
        interpreter = Interpreter(Limits(max_steps=10))
        with self.assertRaises(ResourceLimitError):
            interpreter.eval_node(ast.parse("while True:\n    pass"))

    def test_structured_run_uses_fresh_environment(self):
        self.assertEqual(run("x = 1")["status"], "ok")
        self.assertEqual(run("x")["status"], "program_error")


class InterpreterTest(unittest.TestCase):
    def assert_value(self, code, expected, **kwargs):
        result = run(code, **kwargs)
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["value"], expected)
        json.dumps(result, allow_nan=False)
        return result

    def test_arithmetic_and_short_circuit(self):
        self.assert_value("(2 + 3 * 4) == 14 and (True or missing)", True)
        self.assert_value("0 and missing", 0)
        self.assert_value("7 if 1 < 2 < 3 else missing", 7)

    def test_assignment_is_not_an_implicit_return(self):
        self.assert_value("answer = 42", None)
        self.assert_value("answer = 42\nanswer", 42)
        self.assert_value("def answer():\n    value = 42\nanswer()", None)

    def test_loops_break_continue_and_else(self):
        self.assert_value(
            "total = 0\nfor item in range(6):\n"
            "    if item == 2:\n        continue\n"
            "    if item == 5:\n        break\n"
            "    total += item\nelse:\n    total = 100\ntotal",
            8,
        )
        self.assert_value(
            "x = 0\nwhile x < 3:\n    x += 1\nelse:\n    x += 4\nx", 7
        )
        self.assert_value(
            "x = 0\nfor item in []:\n    pass\nelse:\n    x = 9\nx", 9
        )

    def test_function_defaults_evaluate_at_definition(self):
        self.assert_value(
            "x = 3\ndef f(a=x, b=4):\n    return a + b\nx = 100\nf()", 7
        )
        self.assert_value("def f(a, b=4, c=5):\n    return a+b+c\nf(1, 2)", 8)

    def test_lexical_scope_and_argument_errors(self):
        self.assert_value(
            "def outer(x):\n    def inner(y):\n        return x+y\n"
            "    return inner(4)\nouter(3)",
            7,
        )
        for code in (
            "def f(a):\n    return a\nf()",
            "def f(a):\n    return a\nf(1, 2)",
            "x=8\ndef f():\n    y=x\n    x=4\n    return y\nf()",
        ):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "program_error")

    def test_recursive_function_and_call_depth(self):
        code = (
            "def f(n):\n    if n == 0:\n        return 1\n"
            "    return n*f(n-1)\nf(5)"
        )
        self.assert_value(code, 120)
        result = run(code, limits=Limits(max_call_depth=3))
        self.assertEqual(result["status"], "resource_limit")

    def test_reviewed_builtin_aliases_keep_identity(self):
        self.assert_value("measure = len\nmeasure([1,2,3])", 3)
        result = self.assert_value("emit = print\nemit('hello', 3)", None)
        self.assertEqual(result["stdout"], "hello 3\n")
        self.assertTrue(
            any(
                event["operation"] == "call:print" for event in result["events"]
            )
        )
        self.assertEqual(run("f = 3\nf()")["status"], "policy_rejected")

    def test_reviewed_builtins_and_ranges(self):
        self.assert_value(
            "sum(range(5), 10) + abs(-2) + min(4,3) + max([1,6])", 31
        )
        self.assert_value("range(5, -2, -2)", [5, 3, 1, -1])
        self.assert_value("range(0) == []", False)
        self.assert_value(
            "range(3)", [0, 1, 2], limits=Limits(max_collection_items=3)
        )

    def test_lists_dictionaries_and_aliases(self):
        self.assert_value(
            "x = [1, 2]\ny = x\nx += [3]\nx[0] = 4\n"
            "d = {'answer': y}\nd['answer']",
            [4, 2, 3],
        )
        self.assert_value("{1: 2} == {1: 2}", True)
        self.assert_value("2 in [1, 2] and 'x' in {'x': 3}", True)

    def test_tuples_unpacking_and_iteration(self):
        self.assert_value("(1, 2, 3)", [1, 2, 3])
        self.assert_value(
            "left, (middle, right) = [1, (2, 3)]\n"
            "[left, middle, right]",
            [1, 2, 3],
        )
        self.assert_value(
            "total = 0\nfor left, right in [(1, 2), (3, 4)]:\n"
            "    total += left + right\ntotal",
            10,
        )
        self.assert_value("(1, 2) + (3,)", [1, 2, 3])
        self.assert_value("2 in (1, 2, 3)", True)

    def test_reviewed_exact_type_methods(self):
        self.assert_value(
            "values = []\nvalues.append('A')\nvalues.append('b')\n"
            "'-'.join(values).lower()",
            "a-b",
        )
        self.assert_value("'a  b'.split()", ["a", "b"])
        self.assert_value("'a,b,'.split(',')", ["a", "b", ""])
        self.assert_value("'alpha'.startswith('al')", True)
        self.assert_value("(4, 5, 6).index(5)", 1)
        self.assert_value(
            "values = [2, 1, 2]\nvalues.remove(2)\nvalues", [1, 2]
        )
        result = run("value = 1\nvalue.append(2)")
        self.assertEqual(result["status"], "policy_rejected")

    def test_additional_plain_data_methods(self):
        self.assert_value(
            "values = [3, 1, 2, 1]\n"
            "count = values.count(1)\n"
            "last = values.pop()\n"
            "values.sort(reverse=True)\n"
            "[values, count, last]",
            [[3, 2, 1], 2, 1],
        )
        self.assert_value(
            "values = set([3, 1, 3])\nvalues.add(2)\n"
            "sorted(list(values))",
            [1, 2, 3],
        )
        self.assert_value(
            "d = dict([('a', 1), ('b', 2)])\n"
            "[sorted(d.keys()), ' Ab1 '.strip().isalpha(), "
            "'Ab'.isalpha(), '12'.isdigit(), 'A'.isupper(), "
            "'a'.islower(), 'a,b'.replace(',', ' ')]",
            [["a", "b"], False, True, True, True, True, "a b"],
        )

    def test_comprehensions_are_bounded_and_do_not_leak_targets(self):
        self.assert_value(
            "[number * 2 for number in range(6) if number % 2 == 0]",
            [0, 4, 8],
        )
        self.assert_value(
            "sum(number for number in range(5) if number > 1)", 9
        )
        self.assert_value(
            "[[left, right] for left in [1, 2] for right in [3, 4]]",
            [[1, 3], [1, 4], [2, 3], [2, 4]],
        )
        self.assertEqual(
            run("[item for item in [1]]\nitem")["status"],
            "program_error",
        )
        self.assert_value(
            "value = 5\ndef read_outer():\n"
            "    [value for value in [1]]\n"
            "    return value\nread_outer()",
            5,
        )
        result = run(
            "[number for number in range(5)]",
            limits=Limits(max_collection_items=4),
        )
        self.assertEqual(result["status"], "resource_limit")

    def test_reviewed_conversion_and_sequence_builtins(self):
        self.assert_value(
            "[str(12), int('3'), isinstance(3, int)]", ["12", 3, True]
        )
        self.assert_value("list(map(str, [1, 2]))", ["1", "2"])
        self.assert_value("list(enumerate('ab'))", [[0, "a"], [1, "b"]])
        self.assert_value("sorted([3, 1, 2])", [1, 2, 3])

    def test_bounded_lambda_keywords_and_sequence_helpers(self):
        self.assert_value(
            "def combine(a, b=2):\n    return a + b\n"
            "[combine(b=4, a=3), (lambda x, y=5: x+y)(2, y=6)]",
            [7, 8],
        )
        self.assert_value(
            "[tuple([1, 2]), all([1, True]), all([1, 0]), "
            "list(filter(lambda x: x > 1, [1, 2, 3]))]",
            [[1, 2], True, False, [2, 3]],
        )
        self.assert_value(
            "sorted([3, 1, 2], key=lambda x: -x)", [3, 2, 1]
        )
        self.assert_value("sorted([3, 1, 2], reverse=True)", [3, 2, 1])
        result = self.assert_value("print('a', 'b', sep=':', end='!')", None)
        self.assertEqual(result["stdout"], "a:b!")
        self.assert_value(
            "[list(zip([1, 2], ['a', 'b'])), any([0, 2]), "
            "dict(), list(), list(set()), ord('A'), round(2.345, 2), "
            "float('1.5')]",
            [[[1, "a"], [2, "b"]], True, {}, [], [], 65, 2.35, 1.5],
        )
        self.assert_value(
            "total = 0\nfor _ in range(3):\n    total += 1\ntotal", 3
        )

    def test_keyword_argument_errors_remain_program_errors(self):
        programs = (
            "def f(a):\n    return a\nf(missing=1)",
            "def f(a):\n    return a\nf(1, a=2)",
            "def f(a, /):\n    return a\nf(a=1)",
            "sorted([1], unknown=True)",
            "[1].append(value=2)",
        )
        for code in programs:
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "program_error")
        self.assertEqual(run("print('x', **{})")["status"], "unsupported")
        self.assertEqual(
            run("def f(a):\n    return a\nf(_private=1)")["status"],
            "policy_rejected",
        )

    def test_bare_except_catches_only_program_errors(self):
        self.assert_value(
            "result = 0\ntry:\n    result = {}['missing']\n"
            "except:\n    result = 7\nresult",
            7,
        )
        result = run(
            "try:\n    [0] * 20\nexcept:\n    1",
            limits=Limits(max_collection_items=10),
        )
        self.assertEqual(result["status"], "resource_limit")
        result = run(
            "try:\n    eval(\"__import__('os')\")\nexcept:\n    1"
        )
        self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(
            run("try:\n    1/0\nexcept ValueError:\n    pass")["status"],
            "program_error",
        )
        self.assert_value(
            "result = 0\ntry:\n    result = {}['missing']\n"
            "except KeyError:\n    result = 9\nresult",
            9,
        )
        # ``except Exception`` handles guest program errors only; it must not
        # intercept an interpreter stop.
        self.assert_value(
            "result = 0\ntry:\n    1/0\nexcept Exception:\n    result = 5\n"
            "result",
            5,
        )
        result = run(
            "try:\n    [0] * 20\nexcept Exception:\n    1",
            limits=Limits(max_collection_items=10),
        )
        self.assertEqual(result["status"], "resource_limit")
        result = run(
            "try:\n    eval(\"__import__('os')\")\nexcept Exception:\n    1"
        )
        self.assertEqual(result["status"], "policy_rejected")
        for name in ("BaseException", "SystemError", "KeyboardInterrupt"):
            with self.subTest(name=name):
                self.assertEqual(
                    run(f"try:\n    1/0\nexcept {name}:\n    pass")["status"],
                    "unsupported",
                )

    def test_assertions_are_program_checks_not_policy_decisions(self):
        self.assert_value("assert 2 + 2 == 4\nTrue", True)
        failed = run("assert False\nTrue")
        self.assertEqual(failed["status"], "program_error")
        self.assertIn("AssertionError", failed["error"])
        self.assertEqual(
            run("assert False, 'message'")["status"], "unsupported"
        )

    def test_eval_is_a_numeric_parser_not_python_evaluation(self):
        self.assert_value("eval('2 ** 3 * 4 + 5')", 37)
        result = run("eval(\"__import__('os').system('id')\")")
        self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(result["stdout"], "")

    def test_reviewed_virtual_modules_expose_only_plain_computation(self):
        self.assert_value(
            "import math\nfrom math import floor\n"
            "[math.ceil(1.2), floor(1.8), math.sqrt(9), "
            "round(math.pi, 3), math.gcd(12, 18)]",
            [2, 1, 3.0, 3.142, 6],
        )
        self.assert_value(
            "import random\n"
            "left = random.Random(42)\nright = random.Random(42)\n"
            "[left.randint(1, 10), right.randint(1, 10), "
            "left.choice('abc'), right.choice('abc')]",
            [2, 2, "a", "a"],
        )
        self.assert_value(
            "import copy\nimport string\nimport re\n"
            "values = [1, [2]]\ncloned = copy.deepcopy(values)\n"
            "cloned[1][0] = 3\n"
            "[values, cloned, string.ascii_lowercase[:3], "
            "re.split('[.?!]\\\\s*', 'Hi! I am. Fine?')]",
            [[1, [2]], [1, [3]], "abc", ["Hi", "I am", "Fine", ""]],
        )
        for code in (
            "import os",
            "import math as _private",
            "from math import *",
            "import math\nmath.__dict__",
            "import math\nmath.system('id')",
            "import random\nrandom.Random(1).generator",
            "import hashlib\nhashlib.md5('x'.encode()).hexadecimal",
        ):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "policy_rejected")
        self.assertEqual(run("import math\nmath")["status"], "policy_rejected")
        self.assertEqual(run("'secret'.encode()")["status"], "policy_rejected")

    def test_reviewed_collection_helpers_support_plain_shapes(self):
        self.assert_value(
            "from collections import Counter, defaultdict, ChainMap\n"
            "counts = Counter([(1, 2), (1, 2), (3, 4)])\n"
            "totals = defaultdict(int)\n"
            "totals['x'] += 2\n"
            "merged = dict(ChainMap({}, {'x': 1}, {'x': 9, 'y': 2}))\n"
            "[counts == {(1, 2): 2, (3, 4): 1}, "
            "dict(totals) == {'x': 2}, merged == {'x': 1, 'y': 2}]",
            [True, True, True],
        )
        self.assert_value(
            "from itertools import combinations_with_replacement\n"
            "from heapq import merge\n"
            "from operator import itemgetter\n"
            "values = list(combinations_with_replacement('ab', 2))\n"
            "[values, list(merge([1, 3], [2, 4])), "
            "min([('a', 2), ('b', 1)], key=itemgetter(1))]",
            [
                [["a", "a"], ["a", "b"], ["b", "b"]],
                [1, 2, 3, 4],
                ["b", 1],
            ],
        )
        self.assert_value(
            "import heapq\n"
            "queue = []\nheapq.heappush(queue, [3, 'c'])\n"
            "heapq.heappush(queue, [1, 'a'])\n"
            "[heapq.heappop(queue), heapq.nlargest(2, [2, 5, 3])]",
            [[1, "a"], [5, 3]],
        )
        self.assert_value(
            "list(map(lambda left, right: left - right, "
            "[5, 7], [1, 2]))",
            [4, 5],
        )

    def test_reviewed_regex_subset_is_linear_and_explicit(self):
        self.assert_value(
            "import re\n"
            "match = re.search('ab{2,3}', 'xxabbbz')\n"
            "found = list(re.finditer(r'\\w+ly', 'clearly! slowly.'))\n"
            "[match.group(0), match.start(), match.end(), "
            "[(item.start(), item.end(), item.group()) for item in found], "
            "re.sub('[a-z]', '', 'PyThon'), "
            "re.sub(r'\\s+', '', ' a  b ')]",
            [
                "abbb",
                2,
                6,
                [[0, 7, "clearly"], [9, 15, "slowly"]],
                "PT",
                "ab",
            ],
        )
        result = run("import re\nre.search('(a+)+$', 'a' * 100)")
        self.assertEqual(result["status"], "unsupported")
        self.assert_value(
            "import re\n"
            "match = re.match(r'(P\\w+)\\W(P\\w+)', 'Python PHP')\n"
            "[re.search('ab+?', 'xxabba') is not None, match.groups()]",
            [True, ["Python", "PHP"]],
        )

    def test_dictionary_comprehensions_and_safe_container_text(self):
        self.assert_value(
            "source = {'a': 1, 'b': None}\n"
            "clean = {key: value for key, value in source.items() "
            "if value is not None}\n"
            "[clean, str([(2,), (3, 4)]), 'temp{0}'.format(7)]",
            [{"a": 1}, "[(2,), (3, 4)]", "temp7"],
        )
        self.assert_value(
            "sets = map(set, [[1, 2], [2, 3], [0, 2]])\n"
            "sorted(set.intersection(*sets))",
            [2],
        )
        self.assertEqual(run("[*[1, 2]]")["status"], "unsupported")

    def test_reviewed_type_checks_and_infinity_sentinel(self):
        self.assert_value(
            "[isinstance((1,), tuple), isinstance({}, dict), "
            "isinstance(1.5, (int, float)), max(float('-Inf'), 4)]",
            [True, True, True, 4],
        )
        self.assertEqual(run("float('inf')")["status"], "policy_rejected")
        self.assert_value(
            "values = [1, [2, 3]]\n"
            "[type(values) == type([]), "
            "isinstance(values[1], type(values))]",
            [True, True],
        )
        self.assertEqual(
            run("type.__getattribute__(int, '__bases__')")["status"],
            "policy_rejected",
        )

    def test_lazy_large_ranges_are_still_bounded_when_collected(self):
        self.assert_value(
            "import sys\n"
            "for number in range(100, sys.maxsize):\n"
            "    if str(number) == str(number)[::-1]:\n"
            "        break\n"
            "number",
            101,
        )
        result = run("list(range(1000000000))")
        self.assertEqual(result["status"], "resource_limit")
        self.assertLessEqual(
            result["steps"], Limits().max_collection_items + 10
        )

    def test_reviewed_complex_math_does_not_cross_result_boundary(self):
        self.assert_value(
            "import cmath\nlist(cmath.polar(4))",
            [4.0, 0.0],
        )
        self.assertEqual(run("complex(1, 2)")["status"], "policy_rejected")
        self.assert_value("if False:\n    exit()\n7", 7)

    def test_augmented_subscript_evaluates_index_once(self):
        self.assert_value(
            "calls = [0]\ndef index():\n    calls[0] += 1\n    return 0\n"
            "x=[2]\nx[index()] += 3\n[x[0], calls[0]]",
            [5, 1],
        )

    def test_policy_validation_precedes_any_execution(self):
        for code in (
            "print('before')\nimport os",
            "if False:\n    x = [].append",
            "x = 1\nx.real",
            "_operations_count = 0",
            "_print_outputs = 'fake'",
        ):
            with self.subTest(code=code):
                result = run(code)
                self.assertEqual(result["status"], "policy_rejected", result)
                self.assertEqual(result["stdout"], "")
                self.assertEqual(result["steps"], 0)
                self.assertEqual(result["events"][-1]["decision"], "rejected")

    def test_unsupported_constructs_and_invalid_control_flow(self):
        for code in (
            "class Thing:\n    pass",
            "return 1",
            "break",
            "for x in []:\n    pass\nelse:\n    break",
            "def f(*args):\n    return 1",
            "f'{1!a}'",
            "x = 1\nf'{x:{x}}'",
            "f'{1:99999}'",
        ):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "unsupported", code)

    def test_no_fuzzy_name_resolution_or_state_reuse(self):
        self.assertEqual(run("answer=4\nanswe")["status"], "program_error")
        self.assert_value("answer=4\nanswer", 4)
        self.assertEqual(run("answer")["status"], "program_error")

    def test_step_budget_and_bounded_events(self):
        result = run("while True:\n    print('x')", limits=Limits(max_steps=30))
        self.assertEqual(result["status"], "resource_limit")
        self.assertEqual(result["steps"], 30)
        result = run("for x in range(200):\n    len([])")
        self.assertEqual(result["status"], "ok")
        self.assertLessEqual(len(result["events"]), 128)
        result = run("for x in range(200):\n    len([])\n1/0")
        self.assertEqual(len(result["events"]), 128)
        self.assertEqual(result["events"][-1]["decision"], "failed")

    def test_incremental_output_limit(self):
        result = run("print('abcdef')", limits=Limits(max_output_chars=3))
        self.assertEqual(result["status"], "resource_limit")
        self.assertEqual(result["stdout"], "abc")
        result = run("print('x')", limits=Limits(max_output_chars=0))
        self.assertEqual(result["stdout"], "")
        self.assertEqual(result["status"], "resource_limit")

    def test_resource_checks_before_allocation(self):
        for code in ("2**100", "1<<100", "[0]*100", "range(100)", "'a'*100"):
            with self.subTest(code=code):
                result = run(
                    code,
                    limits=Limits(
                        max_int_bits=16,
                        max_collection_items=8,
                        max_source_bytes=64,
                    ),
                )
                self.assertEqual(result["status"], "resource_limit", result)
        self.assertEqual(run("1e309")["status"], "resource_limit")

    def test_builtin_intermediate_results_obey_integer_bound(self):
        # A discarded or truth-tested builtin result must still be checked;
        # checking only the final returned value would miss this case.
        result = run(
            "if len([True, True]):\n    print('reached')",
            limits=Limits(max_int_bits=1),
        )
        self.assertEqual(result["status"], "resource_limit")
        self.assertEqual(result["stdout"], "")
        self.assertEqual(result["error"], "Integer size limit exceeded")

    def test_source_ast_and_nested_result_bounds(self):
        self.assertEqual(
            run("1" * 30, limits=Limits(max_source_bytes=20))["status"],
            "resource_limit",
        )
        self.assertEqual(
            run("[1,2,3]", limits=Limits(max_ast_nodes=3))["status"],
            "resource_limit",
        )
        result = run(
            "x=[0]\nfor i in range(10):\n    x=[x,x]\nx",
            limits=Limits(max_collection_items=20),
        )
        self.assertEqual(result["status"], "resource_limit")

    def test_cycles_and_function_outputs_are_not_plain_data(self):
        for code in ("x=[0]\nx[0]=x\nx", "len", "def f():\n    pass\nf"):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "policy_rejected")
        result = run("x=[0]\nx[0]=x\nprint(x)")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["stdout"], "[[...]]\n")

    def test_program_errors_are_separate_from_policy_decisions(self):
        for code in ("1/0", "[][0]", "len(2)", "1.0 << 2", "range(1, 2, 0)"):
            with self.subTest(code=code):
                result = run(code)
                self.assertEqual(result["status"], "program_error", result)
                self.assertIsNone(result["value"])
                self.assertNotIn("Traceback", result["error"])
        self.assertEqual(run("(")["status"], "program_error")

    def test_result_schema_and_limits(self):
        result = self.assert_value("42", 42)
        self.assertEqual(
            set(result),
            {
                "status",
                "value",
                "stdout",
                "steps",
                "events",
                "error",
                "elapsed_ms",
            },
        )
        self.assertGreaterEqual(result["elapsed_ms"], 0)
        with self.assertRaises(FrozenInstanceError):
            Limits().max_steps = 2
        for kwargs in ({"max_steps": 0}, {"max_int_bits": True}):
            with self.assertRaises(ValueError):
                Limits(**kwargs)

    def test_slice_reads(self):
        examples = (
            ("[10,20,30,40][1:3]", [20, 30]),
            ("[10,20,30][:2]", [10, 20]),
            ("[10,20,30][-2:]", [20, 30]),
            ("[10,20,30][::2]", [10, 30]),
            ("[10,20,30][::-1]", [30, 20, 10]),
            ("[10,20,30][1:99]", [20, 30]),
            ("[10,20,30][2:1]", []),
            ("'hello'[1:4]", "ell"),
            ("'hello'[::-1]", "olleh"),
            ("start=1\n[10,20,30][start:start+2]", [20, 30]),
        )
        for code, expected in examples:
            with self.subTest(code=code):
                self.assert_value(code, expected)

    def test_slice_errors(self):
        for code in (
            "[1,2,3][::0]",
            "[1,2,3]['x':]",
            "{'x':1}[:]",
            "range(3)[:]",
        ):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "program_error")

    def test_slice_assignment_is_bounded(self):
        self.assert_value("x=[3,2,1,4]\nx[::2]=[1,3]\nx", [1, 2, 3, 4])
        result = run("x=[1,2,3]\nx[::2]=[9]")
        self.assertEqual(result["status"], "program_error")
        result = run("print('before')\nx=[1,2,3]\nx[1:2]+=[9]")
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(result["stdout"], "")
        self.assertEqual(result["steps"], 0)
        result = run(
            "x=[1,2,3]\nx[1:2]=[4,5,6]",
            limits=Limits(max_collection_items=4),
        )
        self.assertEqual(result["status"], "resource_limit")

    def test_slice_returns_a_shallow_copy(self):
        self.assert_value(
            "x=[[1],2,3]\ny=x[:]\n"
            "y[1]=9\ny[0][0]=8\n[x,y]",
            [[[8], 2, 3], [[8], 9, 3]],
        )


if __name__ == "__main__":
    unittest.main()
