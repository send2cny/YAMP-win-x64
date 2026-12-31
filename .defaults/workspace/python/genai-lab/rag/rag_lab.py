"""The two RAG attacks of lab.py under the name the course guide uses.

    python rag/rag_lab.py --attack rag-acl
    python rag/rag_lab.py --attack rag-injection
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lab  # noqa: E402

if __name__ == "__main__":
    lab.main(sys.argv[1:] or ["--attack", "rag-acl"])
