import javax.xml.parsers.DocumentBuilderFactory;

// Upload to the scanner: expected Stage 4 S4-JAVA-XXE / CWE-611.
class Unsafe7 {
    void configureParser() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(
            "http://xml.org/sax/features/external-general-entities", true);
    }
}

// This demonstrates a configuration indicator; no XML input is executed.
// Upload this source or run tools/check_new_rules.py to inspect it.
