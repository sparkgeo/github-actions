#!/usr/bin/env bash
# Shared by plan.sh and removed.sh (issue #287); source it, do not run it.
# check_stack <path>: stops with exit 2 unless the stack path is relative and has no '..'.
check_stack() {
  case "/$1/" in
    */../*|//*) echo "::error title=infracost::stack path must be relative with no '..': $1"; exit 2 ;;
  esac
}
