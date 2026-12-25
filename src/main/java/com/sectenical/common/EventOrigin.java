package com.sectenical.common;

public enum EventOrigin {
    UNKNOWN("Unclassified"), SIMULATED("Simulated"), TETRAGON_API("Tetragon API");

    private final String label;
    EventOrigin(String label) { this.label=label; }
    public String getLabel() { return label; }
}
