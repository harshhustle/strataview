package com.acme.legacy;

import java.util.HashSet;
import java.util.Set;
import javax.ws.rs.core.Application;

public class LegacyApp extends Application {
    @Override
    public Set<Class<?>> getClasses() {
        Set<Class<?>> classes = new HashSet<>();
        classes.addAll(Scanner.find("com.acme"));
        return classes;
    }
}
